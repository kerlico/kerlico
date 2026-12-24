# Kerlico 数据面与协议深度优化指南

本文档完整沉淀了 Kerlico 在将 `mieru` 协议从标准实现推进到代际性能飞跃（`v2.2.1` $\to$ `v2.3.0`，实测对比上游官方实现：1 Gbps TCP 总 CPU 降低 **2.35×~2.56×**、用户态 CPU 降低 **3.90×**；UDP 500M CPU 降低 **3.84×**；UDP 1 Gbps 上行唯一跑满线速且单位带宽能效提升 **3.0×~3.3×**、内存降低 **8.6×**）过程中验证过的全部底层算法、字节流架构、C++20 微架构技巧与操作系统内核卸载方法。

> **维护约定**：优化仓库内任何协议（`vless`、`ss2022`、`anytls`、`hy2`、`wg`、`openvpn`、`socks5`）或共享热路径（`outbound`、`ipstack`、`dns`）前，先对照本文档逐项审视；在后续优化迭代中发现新的有效优化思路、微架构技巧或底层反模式时，**必须在同一次改动中同步更新本文档**。

---

## 0. 优化目标函数、边界铁律与三笔成本账

### 0.1 目标函数与两条不可逾越的铁律

1. **核心目标函数**：在相同带宽下将总 CPU 占用（`User + Sys`）压到物理极限；即在相同单核/多核 CPU 预算下榨出最大吞吐（Mbps / Mpps）。内存可以在合理上限内用于换取吞吐（如线程私有预分配池、定长环），但通过**虚拟页按需懒缺页（Demand Paging）+ 峰值滞回收缩**，稳态物理常驻内存（RSS）仍应显著低于上游 GC 语言实现。
2. **铁律一：100% 线格式字节级互通**。任何外部官方客户端（`mita`、`Xray`、`sing-box`、`Hysteria 2`、`shadowsocks-rust`、`WireGuard`、`OpenVPN`）与远端第三方落地节点必须零感知直连。所有优化只改变**服务端内部代数求值路径、内存驻留拓扑、并发调度模型与内核 I/O 接口**，绝不改动 1 bit 线协议语义（含 TCP 半关闭 `EOF` 下行排空与双向空闲回收语义）。
3. **铁律二：模块边界不破防**。协议入站只做认证与帧解封装并交出 `Handoff`，**拨号唯一归属 `src/outbound`**（即便采用事件驱动无线程接管 `target_fd`，也必须由 `Outbound::dial_native` 完成 FakeDNS 还原、嗅探、节点分流规则求值、私网防泄漏拦截、流量统计绑定与非阻塞 `connect` 后再移交描述符）；落地凭据绝不进入日志、API 与错误消息。

### 0.2 数据面每一字节的“三笔成本账”

任何代理协议的数据面开销本质上都由三部分相加，必须先通过满载采样（macOS `/usr/bin/sample`、Linux `perf record/report`）结合 `/usr/bin/time -v` 拆清 `User%` 与 `Sys%` 主导项再动刀：

```mermaid
flowchart LR
    K_IN["内核收包<br/>Sys: syscall / so_lock / copyout"] --> U_PROC["用户态协议与密码加工<br/>User: AEAD / Hash / 容器 / 引用计数"]
    U_PROC --> U_COPY["用户态倒手搬运 (目标: 归零)<br/>User: memmove / vector 清零 / 环形缓冲中转"]
    U_COPY --> K_OUT["内核发包<br/>Sys: syscall / GSO / io_uring / ZC DMA"]
```

- **第一笔：用户态算力税（User Processing）**——AEAD 加解密、KDF/Hash、混淆位运算、会话查表、容器分配、原子引用计数增减、缓冲区隐式 `memset(0)`。
- **第二笔：用户态搬运税（User Relocation）**——字节在 `recv` 缓冲、解密临时块、`pipe_` 环形缓冲、转发线程 `io_buf`、加密拼包缓冲之间的反复 `memcpy`/`memmove` 及由此造成的 L1D/L2 Cache 污染。**终极目标是把这一项彻底归零。**
- **第三笔：内核过关与同步税（Sys Syscall & Contention）**——每包一次 `sendto`/`recvfrom`/`read`/`write` 系统调用陷入、多线程争抢同一套接字内核 `so_lock`、每流双线程 `condvar`/`futex` 跨核唤醒、高频 `epoll_ctl` 红黑树增删。

---

## 1. 密码学代数消元、融合汇编直调与多包纵向转置 SIMD

代码参考：`src/protocols/mieru/mieru.hpp`、`src/protocols/mieru/mieru.cpp`。

### 1.1 代数子密钥提公因式（Subkey Factoring & Invariant Caching）

许多现代协议使用长 Nonce AEAD 或基于每包盐派生子密钥。以 `XChaCha20-Poly1305(K, N[0..24))` 为例，其代数定义等价于两步：

$$K_{\text{sub}} = \operatorname{HChaCha20}(K,\, N[0..16)), \qquad C = \operatorname{ChaCha20-Poly1305}(K_{\text{sub}},\, 0^{32} \parallel N[16..24))$$

由此可直接推导出两项零妥协消元：

- **流式 $2^{64}$ 子密钥不变量（`StreamAead`）**：TCP 流每帧 Nonce 按大端递增 `+1`。除非低 64 位 `N[16..24)` 发生全 `0xFF -> 0x00` 进位（每 $2^{64}$ 帧才发生一次），否则前 16 字节 `N[0..16)` 在整条流生命周期内**恒定不变**！在 `StreamAead` 中缓存当前 $K_{\text{sub}}$ 与小端 `uint64_t nonce_lo_`，每帧仅用一条 `bswap64` 递增低 64 位（仅在 `nonce_lo_ == 0` 进位时重算一次 `HChaCha20`），直接**消除 99.999% 的 `HChaCha20` 调用开销**。
- **同包多段子密钥共享（`PacketSubkeyAead`）**：当同一 UDP 数据报内的加密帧头（32B metadata）与加密载荷共享同一 24B Nonce（或共享前 16B 前缀）时，每包仅派生一次 $K_{\text{sub}}$ 供两段复用，**立省 50% 子密钥派生开销**。

### 1.2 绕过通用 `EVP_AEAD_CTX` 直调 BoringSSL 融合汇编

- **痛点**：BoringSSL 的通用 `EVP_AEAD_CTX` 高达 **584 字节**；每次临时包上下文 `init` + `cleanup` 都要经历函数指针表间接跳转、`CRYPTO_IOVEC` 通用分支检查，且析构时强制调用不可被编译器优化掉的 `OPENSSL_cleanse`（`volatile` 循环清零 584B 栈内存）。在小包高频路径上，包装层开销甚至超过加密本身。
- **解法**：直接调用 BoringSSL 内部已由 CPU 特性分派好的融合汇编入口 `chacha20_poly1305_seal` / `chacha20_poly1305_open`（栈上仅构造 48B / 64B 紧凑参数 `union chacha20_poly1305_{seal,open}_data`）。包级 AEAD 上下文缩小至 **45 字节平凡可析构（trivially destructible）栈结构体**，单这一项在微基准下令单核小包吞吐跃升 **+76%**（`1.81 -> 3.19 Mpps`）。
- **分离 Tag 原地解密（`open_gather`）**：当线格式在密文与 Tag 之间或前后插有随机 Padding 时，直接使用支持分离 `ciphertext_ptr` 与 `tag_ptr` 的入口原地解密，无需先把离散片段 `memcpy` 拼成连续缓冲。

### 1.3 定长短帧头的 4/8 路纵向转置多包 SIMD（Multi-Buffer Vertical Transposition）

- **核心洞察**：BoringSSL 的单包 AVX2/NEON 汇编采用**横向向量化**——在**同一个包**内部并行计算 4~8 个 64B ChaCha20 块（256~512B）。这对 1400B 大载荷极快，但面对代理协议中普遍存在的 **16B~32B 定长加密帧头**（如 `mieru` 32B metadata、`ss2022`/AEAD 加密长度头、控制包/独立 ACK），单包不足 1 个 64B 块，导致单包 SIMD **75%~87.5% 的向量通道完全空转**！
- **纵向转置（AoS $\to$ SoA in Registers）**：将 4 个包（ARM64 NEON `uint32x4_t` / x86 SSE2 `__m128i`）或 8 个包（x86 AVX2 `__m256i`）的对应状态字 `state[0..15]` 纵向装入 16 个 SIMD 寄存器（寄存器 `v[i]` 同时持有 8 个不同包的第 `i` 个 32-bit 状态字）：
  1. **零对角线 Shuffle**：单包横向 ChaCha20 每轮后必须做跨通道对角移位（`pshufd` / `EXT`），而纵向布局下所有 16 个状态字各自在独立寄存器中，列轮与对角线轮**纯靠寄存器编号重映射完成，跨通道 Shuffle 指令数为 0**！16-bit / 8-bit 循环旋转直接化为单条硬件字节重排（`REV32`/`TBL` 或 `_mm256_shuffle_epi8`），12-bit / 7-bit 化为移位插入（NEON `USHR + SLI`）。
  2. **双半块 + 展开 128-bit 基数 $2^{44}$ `Poly1305`**：实现 `hchacha20_subkey_batch4/8` 与 `chacha20_poly1305_{seal,open}_meta32_batch4/8`，一次批量产出 `counter=0` 的 Poly1305 一次性密钥与 `counter=1` 的 32B 密钥流，配合完全展开 3 块、利用 `__uint128_t` 硬件 `MUL + UMULH` 的 $2^{44}$ 基数 `Poly1305` MAC。
  3. **跨端口同密钥指针聚簇（`WindowKeyEntry*` Clustering）**：多端口客户端虽发往不同本地端口、拥有不同会话，但底层共享同一个用户时间窗主密钥。在收包批处理入口按 `const WindowKeyEntry*` 指针相等性跨端口聚簇后再送入 8 路 AVX2 引擎，确保端口交错到达时 8 通道依然 100% 满载。
  4. **1..3 尾包掩码补齐（Tail-Masked 100% SIMD）**：批次余数 `1..3` 个包**绝不回退标量 C++**（实测标量尾包在非整批流量下会吃掉 `6.0%` CPU），而是用第 0 个合法包补齐 4 槽跑一次 4 路 SIMD，仅将前 `rem` 个槽位结果写回。
  5. **出口控制包延迟攒批封包**：收包循环期间触发的纯帧头响应（如独立 ACK）先推入 `reactor_tx_meta_` 待发数组，在批次末尾统一走 8/4 路纵向 SIMD 批量加密后集中发出。

### 1.4 哈希中间态预计算与寄存器级 KDF

- **前缀中间态驻留（`UserHintHasher`）**：当协议需要对 `StaticKeyPrefix || DynamicNonce` 高频求 SHA-256 时，若固定前缀跨过一个或多个完整 64B 分组，构造期预先算好前 `N*64` 字节的 SHA-256 中间态 `midstate_[8]`，并预填好尾部 64B 分组模板（静态余数 + 动态槽空位 + `0x80` 终止字节 + 大端总位长）。每包仅向模板写入 16B 动态 Nonce，直接调用一次硬件分派的 `SHA256_TransformBlocks(state, block, 1)`（自动命中 ARMv8 `SHA2` 或 x86 `SHA-NI` 指令）；批量接口 `apply_batch` 更将尾块模板拷贝外提到包循环之外。
- **预置密钥寄存器级 PBKDF2（`PreKeyedPbkdf2`）**：对固定密码预先算好 HMAC 的 `ipad_state[8]` 与 `opad_state[8]`，将 64 轮 PBKDF2-HMAC-SHA256 彻底化简为 130 次纯寄存器/栈驻留的单块 `SHA256_TransformBlocks`，零堆分配、零 `EVP_MD_CTX`。

### 1.5 代数循环群轨道分解与并行前缀位置换 SIMD

- **轨道周期折叠**：对含旋转掩码的位交织算法，利用恒等式 $\operatorname{rot}_{64}(H \parallel H, s) = \operatorname{rot}_{32}(H, s \bmod 32) \parallel \operatorname{rot}_{32}(H, s \bmod 32)$ 将轨道周期严格限制在 32 以内，启动期预计算全部轨道掩码。
- **5 级并行前缀“羊群与山羊” SIMD + CPUID 精确门控 BMI2**：将 $O(\text{bits})$ 逐比特分支循环改写为 *Hacker's Delight* §7-4 的 5 步无分支并行前缀压缩/展开算法，用 NEON / SSE2 双 64-bit 车道并发求值（吞吐提升 **15.2×**）。在 x86_64 上通过运行时 CPUID 动态启用单指令硬件 `_pdep_u64` / `_pext_u64`，但**必须显式排除 AMD Family `<= 0x17`（Zen 1 / Zen 2 及更早架构）**——这些处理器上 `PDEP`/`PEXT` 由 18~300 周期的微码模拟实现，开启后反而不如 SSE2 并行前缀！

### 1.6 线程私有 16 KiB SIMD ChaCha20 CSPRNG 池

每包抽取随机 Padding 字节与随机 Nonce 时，避免逐包调用 `RAND_bytes`（含 DRBG 状态更新开销）。使用 `thread_local` 16 KiB 随机池：池空时调用一次 `CRYPTO_chacha_20`（AVX2/NEON）批量刷出 16 KiB 密钥流，每消耗 256 KiB 自动从 `RAND_bytes` 重新注入 32B 真随机种子，随机字节生成开销下降 **>95%**。

---

## 2. 字节级“零挪窝”（零用户态拷贝）内存管线

代码参考：`src/protocols/mieru/inbound.cpp`、`src/outbound/outbound.cpp`。

**核心设计准则**：载荷字节自内核 `readv`/`recv` 落入用户态起，至通过 `writev`/`sendmsg` 进入对端内核套接字止，**在用户态内存中的物理地址绝不移动一次（零 `memcpy`/`memmove`），全部加解密均在 `in == out` 同一地址原地完成**。

### 2.1 TCP 下行：预留帧头空隙 `::readv` 直读 + 原地加密

传统写法先 `read(target_fd, io_buf)`，再为每段拼帧头把明文 `memcpy` 到 `tx_buf` 加密后 `send`，平白多出整包用户态搬运。零挪窝管线（`recv_and_seal_tcp_downlink_direct` + `StreamAead::seal_frame_inplace`）：

1. **预抽随机空隙**：在载体连接的 `tcp_tx_buf_` 中预先为最多 4 个 16 KiB 分片抽好随机前后缀 Padding 长度，精确预留每段前部的 `[nonce24?] + meta32 + tag16 + prefix_pad` 字节空隙；
2. **散射直读到位**：构造 `struct iovec iov[4]` 直接指向上述 4 段空隙之后的**最终密文落点**，执行单次 `::readv(target_fd, iov, 4)`（或 `io_uring` `IORING_OP_READV`），由内核 `copyout` 一步把明文写到最终位置；
3. **热缓存原地封包**：对填满的前若干段与最后一个短读段，就地回填帧头并执行 `in == out` 原地 AEAD 加密（此时数据刚离开内核写进 L1D Cache，缓存命中率接近 100%），紧贴最后一个分片的**实际读出末尾**写入 `tag16 + suffix_pad`（短读不留任何未初始化空洞），随后单次 `::send` 直发客户端。

### 2.2 TCP 上行：接收缓冲原地解密 + `iovec` 散射 `::writev` + `MSG_DONTWAIT` 跨界尾追加

1. **原地解密切片收集**：在 256 KiB `BufferedTcpInput` (`in.buf`) 上原地解密收到的每一帧，不把明文拷入中间 `pipe_` 环形缓冲，而是将位于 `in.buf` 内部的明文切片 `{plain_ptr, plain_len}` 推入栈内联 `struct iovec tcp_direct_iov_[32]`（物理相邻切片自动合并延长 `iov_len`）；
2. **`MSG_DONTWAIT` 免滑动尾追加**：当 `in.buf` 解析至末尾遇到半包残帧且尾部剩余容量 `cap - tail >= 16 KiB` 时，**先不调用 `memmove` 把残帧滑回缓冲区头部**，而是立刻发起一次非阻塞 `::recv(..., MSG_DONTWAIT)` 将内核套接字里紧随其后的字节追加进 `[tail .. cap)`，继续解包并并入同一批 `tcp_direct_iov_`；
3. **直散射出站与惰性回退**：一次性调用 `::writev(target_fd, tcp_direct_iov_, cnt)` 从 `in.buf` 直接散射写入目标 `target_fd`！仅当 `target_fd` 内核发送缓冲满返回 `EAGAIN` / 部分写时，才**惰性分配** `pipe_` 暂存未写完的尾数并注册可写事件异步排空（通畅链路上 `pipe_` 终生不分配，占用 0 字节）。
4. **生命周期硬约束**：在执行任何 `in.buf` 残帧向头部的 `memmove` 紧缩、或发起可能覆写已消费前缀的新一轮 `recv` 之前，**必须先强制刷空全部挂起的 `tcp_direct_iov_`**，严防悬垂指针。该管线在实测采样中将原本占 `6.4%` 的 `_platform_memmove` 直接压至 **`0` 采样**。

### 2.3 阻塞流消费者的 Parked-Reader 零缓冲直写绕过

当下游不是原生 `target_fd` 而是同步调用 `read_app(user_buf, cap)` 的阻塞消费者（例如经由远端代理协议链式转发的 Landing 流）时，若 `pipe_` 为空，读线程在 `rx_mu_` 下登记 `parked_dst_ = user_buf` 后睡眠；生产者线程收到并解密出按序数据后，直接在锁内写入 `parked_dst_` 并唤醒读线程，彻底省去 `生产者 -> pipe_ -> 消费者` 的双倍拷贝。

### 2.4 侵入式引用计数线帧池（`RefWireSlabPool`）与“罕见丢包反向解密恢复”

- **多消费者零拷贝共享**：针对需要驻留重传窗的协议（如 `mieru` UDP ARQ），构建 64B 对齐的 2 KiB `RefWireSlab` 池（含 `std::atomic<uint32_t> refs`、每线程 64 槽无锁快表 + 全局弹栈池）。下行封包直接将完整线格式密文写入 `RefWireSlab`，随后 `flights_` 重传窗、96B 异步发送槽位（从原先内嵌 16 KiB 缓冲的 `16.4 KiB/槽` 缩小 **170×** 至 `96 B/槽`，整条队列常驻 L2 Cache）、Linux GSO 聚合器与 `IORING_OP_SENDMSG_ZC` 内核 DMA 钉页表**共享同一个 `RefWireSlabHandle` 引用计数**，零二次拷贝。
- **绝不为 `< 0.1%` 的丢包率预拷明文备份**：若担心重传或 MTU 变化需要重新以新序号/新包头重封装，传统做法会在 `tx_mu_` 锁内为每个包额外 `memcpy` 一份明文副本——这相当于为 0.1% 的概率让 99.9% 的正常包付出双倍内存与拷贝税！更优解是**只存这一份已加密的 `RefWireSlab`**；仅当真正发生丢包重传或 TLP 探测时，才用会话密钥将该 `RefWireSlab` 原地反向解密还原出明文再重封包。

### 2.5 纯流剥壳后的内核 `splice()` 管道直通

对于已完成握手剥壳、后续数据面无需用户态逐帧改写的 TCP 协议（如 `socks5` TCP CONNECT，或 `vless` Vision 进入 `kCommandDirect` 裸 TLS 直通态），通过 `InboundStream` 暴露底层 `fd`，在 Linux `src/outbound/outbound.cpp` 中直接走 256 KiB 管道 `splice()`，让字节全程留在内核页缓存内零用户态往返。

### 2.6 内层代理帧的定长二进制键与预编码模板

消除内层 UDP 多路复用（如 `0x03`、`socks5` UDP、`XUDP`）中每包 `inet_ntop` 格式化 `"ip:port"` `std::string` 查表和 `std::vector` 头部插入：统一采用 24B 定长二进制 `UdpTargetKey`（含预混合哈希）作为平面哈希表键，并在关联建立时一次性预编码好二进制目标地址头模板（如 `cached_udp_hdr[22]`），后续每包直接双段 `iovec` 发送或固定偏移写入。

---

## 3. C++20 容器去抽象化与编译器微架构级榨取

代码参考：`src/protocols/mieru/containers.hpp`、`src/protocols/mieru/inbound.cpp`、`src/protocols/mieru/mieru.cpp`。

### 3.1 废除字节缓冲 `std::vector<uint8_t>` 的强制清零税（`AlignedRawBuf`）

C++ 标准规定 `std::vector<uint8_t>(N)` 与 `.resize(N)` 必须将新增元素值初始化为 `0`（触发整段 `memset(0)`），哪怕紧接着下一行就是 `recv()` 或 AEAD 加密全覆盖写入；同时默认分配器仅保证 8/16B 对齐。所有热路径字节缓冲统一使用 `AlignedRawBuf`（底层 `::operator new[](cap, std::align_val_t{64})`）：

- **零初始化税**：分配与扩容不写任何内存字节；
- **64B 缓存行与 AVX2 自然对齐**；
- **虚拟内存懒缺页友好**：预留 256 KiB 连续地址空间只要未实际触碰高地址页，操作系统不分配物理页帧，空闲连接 RSS 零浪费。

### 3.2 栈内联免默认构造数组（`SmallVec<T, InlineN>`）与热路径大栈数组禁零铁律

- 热路径局部动态集合（待重传包列表、批次脏会话列表、cork 链路列表、微聚合切片）一律使用基于未初始化字节存储 `alignas(T) unsigned char storage_[InlineN * sizeof(T)]` 的 `SmallVec<T, InlineN>`：稳态零堆分配、未用槽位零默认构造，`clear()` 对平凡类型仅是 `size_ = 0` 单条寄存器写。
- **严禁在每包/每批次函数内对大栈数组写 `= {}`**：Linux 6.12 实机压测证实，对 64 槽 `msghdr[64]` + `sockaddr_storage[64]` + `iovec[64]`（约 `15.4 KiB`）随手加 `= {}` 零初始化，在 100M~500M 中小批次下会凭空烧掉 **4%~7% CPU**！热路径大栈数组必须声明为未初始化，**只按实际活跃元素数 `[0 .. active_cnt)` 精确赋值**；同理，将 `std::string`、`UserHintHasher` 等重对象严格下沉到 `[[unlikely]]` 新握手慢分支内部按需构造。

### 3.3 线程私有代际缓存裸指针化（消灭稳态 `std::shared_ptr` 原子引用计数）

每包查表若拷贝一次 `std::shared_ptr<Session>`，就会在会话控制块上产生一对 `lock xadd` / `ldaddal` 原子读改写，多核或高频单核下开销显著。通过由容器变更代际号 `epoch` 校验的线程私有缓存（`ReactorRxCache`），只要 `epoch` 未变，底层会话表必持有强引用存活：热路径查表、解包、聚簇全程传递裸指针 `Session*` / `const WindowKeyEntry*`，仅在将会话首次标记进当前批次脏集合（每批次至多 1 次）或跨线程投递异步工作项时才获取一次 `shared_ptr`。

### 3.4 数据面禁用树与链表哈希：平面开放寻址、位图环与 SIMD 过滤器

数据面每包路径**严禁使用 `std::map`、`std::set`、`std::unordered_map`、`std::list`**（每次增删伴随堆分配与指针追逐 Cache Miss），统一替换为以下高局部性结构：

| 场景 | 淘汰的标准库结构 | 高性能替代结构（`containers.hpp`） | 关键微架构特性 |
|---|---|---|---|
| 键值查找 / 路由映射 | `std::unordered_map` | `FlatHashMap` + 两级 `PeerContext` | 2 的幂开放寻址线性探测（高墓碑率原地自紧缩）；同源端口单会话命中 `PeerContext::hot_session` 单指针快路 |
| 线程热会话快表 | 直接映射单槽数组 | `64 × 2` 路组相联 `ReactorRxCache` | 2 路组相联 + MRU 交换，彻底化解多端口（8~16 端口）客户端哈希桶生日碰撞抖动 |
| 序号重传窗 / 乱序重组窗 | `std::map<uint32_t, Pkt>` | `FlightRing` / `ReorderRing` (`SeqRing`) | 2 的幂回绕掩码 $O(1)$ 寻址 + `uint64_t` 占用位图，用单条 `__builtin_ctzll(~word)` 指令 $O(1)$ 扫出连续按序区间；64 $\to$ 4096 槽按需生长 |
| 流式异步回退缓冲 | `std::deque<uint8_t>` | `ContiguousByteRing` | 单/双连续跨度支持零拷贝 `writev`；`> 256 KiB` 突发块排空即缩回 `32 KiB`，常规块空闲滞回收缩 + 10s 定时 `trim_if_empty(0)`，根除瞬峰内存永久驻留 |
| 细粒度 RTO/TLP 定时器 | `std::priority_queue` + 惰性删除 | 4 叉内联索引堆 `MicroTimerHeap` | 会话内维护 `heap_idx`，$O(\log_4 N)$ 原地更新/取消定时器，零堆节点分配 |
| 滑动窗口防重放 | 全局锁 `std::unordered_set` / 双缓冲清空 | 64 分片 16 路 `SimdReplayFilter` | 每分片占独立 64B 缓存行防伪共享；每桶恰好 64B 含 16 个 1B 指纹 Tag，单条 SSE2/NEON 指令并行比对 16 路，满桶淘汰最旧项无清空盲区 |

### 3.5 编译器代码生成（Codegen）细节榨取

1. **`uint8_t* __restrict` 解除严格别名枷锁**：C++ 标准 `[basic.lval]` 允许 `unsigned char*` / `uint8_t*` 合法别名任意对象（包括当前类的成员变量）！若输出缓冲指针不标 `__restrict`，每向缓冲区写一字节，编译器都必须假设类成员可能被篡改而被迫从内存重读字段并放弃循环向量化。所有核心编解码、帧头读写与密码封装指针形参均应加 `__restrict`。
2. **静态函数指针跳板替代 `std::function`**：热路径回调一律使用 `void (*fn)(void* ctx, ...) noexcept` + `void* ctx`，消除 `std::function` 的间接虚调用与闭包溢出堆分配。
3. **单遍寄存器字节序编解码与无除法抽样**：协议字段统一用定长 `memcpy` + `__builtin_bswap16/32/64`（编译为单条 `REV` / `BSWAP` 寄存器指令）；随机数取模避开 20~40 周期的整数除法 `%`，优先用 2 的幂区间位与 `& (2^k - 1)`。
4. **时钟系统调用批次下沉**：将 `steady_now_ns()`（`clock_gettime(CLOCK_MONOTONIC)`）提升到每轮 I/O 排空批次入口仅调用 1 次，全批次 64 包共享时间戳；分钟级鉴权墙钟存入 50ms 刷新的 `thread_local` 粗缓存。
5. **跨编译器 `target("avx2")` 多版本化规范**：在标有 `__attribute__((target("avx2")))` 的函数内，**严禁将调用 `__m256i` intrinsic 的子过程写成 C++ Lambda**——GCC 14 与 Clang 19 均不会将外层函数的 `target("avx2")` 属性继承给 Lambda 生成的 `operator()`，导致内联报错。必须提取为顶层 `static inline __attribute__((target("avx2"), always_inline))` 独立函数。

---

## 4. 事件驱动无线程转发与硬件亲和并发架构

代码参考：`src/protocols/mieru/inbound.cpp`、`src/outbound/outbound.cpp`。

### 4.1 事件驱动无线程原生 TCP 转发（`NativeRelayReactor`）

- **痛点**：传统阻塞流接口为每条代理子流创建 2 个转发线程（上下行各一）配合 `poll()` 与 `condition_variable`。仅仅 8 条并发流就会产生 16+ 个高频抢占线程与每秒数万次跨核 `futex` 唤醒，在采样中吞噬近半总 CPU。
- **架构兼容的零线程接管**：`Outbound::dial_native` 照常执行全部出站职责（FakeDNS 还原、嗅探、分流规则、私网校验、统计绑定、非阻塞 `connect`）；建连成功后调用虚接口 `InboundStream::try_adopt_native_tcp_fd(target_fd, stats)`。支持的协议将 `target_fd` 注册进进程内惰性启动的 4 分片 `NativeRelayReactor`（macOS `kqueue` / Linux `io_uring` + `epoll`），`dial_native` 随即直接返回——**0 个每流转发线程、0 次条件变量唤醒**，实测多流满载总 CPU 直接下降 **29%~56%**。

### 4.2 载体连接分片亲和与多流 `tcp_cork`

同一条多路复用载体连接（如 `MieruLink`）派生出的所有子流，按载体指针哈希固定分配到**同一个** `NativeRelayShard` 事件循环线程：

- 同一载体的所有下行子流天然在单线程内串行封包写出，`send_mutex_` 几乎零跨核争用；
- 单个 Reactor Tick 内有多条子流同时可读时，自动在载体上开启 `tcp_cork`：各子流原地加密帧连续排入同一块 `tcp_tx_buf_`，Tick 收尾时**合并为单次 `::send`** 刷入内核。

### 4.3 `alignas(64)` 全双工收发锁物理隔离与全局指针序无死锁加锁

- 会话接收锁 `rx_mu_` 与发送锁 `tx_mu_` 必须各自 `alignas(64)` 独占独立缓存行，根除双向同时跑满时的 **MESI 缓存行伪共享乒乓**。
- 跨方向高频只读字段（如捎带 ACK 读取的 `atomic_next_recv_`、发送检查读取的 `atomic_adv_win_`）放在独立缓存行用 `acquire/release` 原子量无锁同步；**绝对禁止嵌套同时持有 `rx_mu_` 与 `tx_mu_`**。
- 当批量异步提交（如 `io_uring` 多会话 `IORING_OP_WRITEV`）必须同时锁住一批会话的 `rx_mu_` 直至 `io_uring_enter` 返回时，先对 `Session*` 列表按 **`std::less<Session*>` 全局内存地址严格排序并去重**后顺序加锁，从根源上保证无死锁。

### 4.4 L2 热缓存 TCP Flat-Combining 与 96B 槽异步 UDP Flat-Combining

多线程同时对同一套接字调 `send`/`sendto` 会在内核态激烈争抢 `so_lock`（macOS 8 线程并发 1 Gbps UDP 时 `Sys CPU` 曾高达 `177%`）。采用 **Flat-Combining（扁平合并）**：

- `try_lock` 未抢到发送权的线程**绝不阻塞等锁后再自己调系统调用**，而是把轻量发送请求（TCP 借用调用方栈缓冲 + 复用 `thread_local` 条件变量；UDP 投递 96B `RefWireSlabHandle` 槽位后立即返回不阻塞）挂入合并队列；
- 当前唯一持有发送权的 **Combiner 线程**循环排空队列，在单线程 L2 热缓存下统一打包成 `writev` / `UDP_SEGMENT` GSO / `sendmmsg` / `io_uring` 批量下发内核（实测 UDP 1G `Sys CPU` 从 `177%` 降至 `45%`，吞吐提升 **3.29×**）。

### 4.5 无锁三窗用户快照与 1024 槽源 IP 亲和预测

- 用户目录采用不可变快照（`UserDirectory`）原子指针替换，预派生 `(W-120s, W, W+120s)` 三时间窗全部密钥，支持 gRPC `Users/Add`、`Users/Remove` 热增删而数据面**零读写锁**。
- 多用户节点配合 1024 槽无锁 64-bit `(ip_tag32 << 32) | user_idx32` 原子亲和预测表：新会话/新端口首包按客户端源 IP 优先试探上次成功认证的用户槽位，将多并发连接客户端的握手复杂度从 $O(U)$ 降为 **$O(1)$ 单次命中**。

### 4.6 1 MiB 紧凑栈工作池与确定性析构顺序

淘汰每连接 `std::thread(...).detach()`，统一使用 1 MiB 栈 `CompactThread` 与有界可复用 `SessionWorkerPool`。组件关停严格执行四步序：**① 置 `stopping`、对监听 FD 执行 `::shutdown(SHUT_RDWR)` 并唤醒所有阻塞点 $\to$ ② `join()` 接受线程与全部工作线程后再 `::close(listen_fd)` $\to$ ③ 线程退出后立即关闭其专属 `io_uring` 描述符（冲刷在途内核引用）$\to$ ④ 最后销毁 ZC 钉页表、`RefWireSlabPool` 与会话对象**。

### 4.7 机会主义“自动分叉”多核批量 AEAD（`src/core/parallel_crypto.hpp`）

单条高速加密代理流在单线程 Reactor 下的吞吐天花板由内核 TCP 收发速率 $B_{\text{tcp}}$ 与单核 AEAD 速率 $B_{\text{aead}}$ 的**调和平均**决定：

$$B_{\text{single}} \approx \frac{1}{\frac{1}{B_{\text{tcp}}} + \frac{1}{B_{\text{aead}}}}$$

例如当单核裸 TCP 达 `~60 Gbps`、单核 TLS 1.3 / ChaCha20-Poly1305 达 `~31 Gbps` 时，单核串行流水线被严格锁死在 `~20.5 Gbps`。受 ZIO 自动分叉（Auto-Fork）启发，`ParallelCryptoPool::try_parallel_for` 在**零空闲 CPU、满载零超订**前提下突破单流密码学天花板：

1. **序号 / Nonce 前置原子批申领（解锁单流无锁并行 AEAD）**：
   - **TLS 1.3（VLESS REALITY / Vision `kCommandEnd` / XHTTP）**：BoringSSL 的 `const EVP_AEAD_CTX` 在 `EVP_AEAD_CTX_init` 后完全只读不可变。通过 `RecordCipher::claim_{write,read}_sequences(N)` 一次性申领连续 `[base_seq, base_seq + N)` 序号，多核即可在同一缓冲区上无锁并发执行 `seal_inplace_at_seq` / `seal_two_into_at_seq` / `open_inplace_at_seq`（`8 × 16 KiB` 下行 `::readv`、延迟 `PBUF_RING` 波次合包与 `16` 记录上行 `wbuf` 原地解密）。
   - **隐式递增流密码（Mieru TCP `StreamAead`）**：缓存的 $2^{64}$ `HChaCha20` 子密钥令每帧 Nonce 仅为 `subkey` + `nonce_lo64 + k`。发送端对 `>= 4` 段分片先用 **8/4 路纵向转置 SIMD（`seal_meta32_stream_batch`，含 x86_64 SSE2 4 路转置 `hchacha20_sse2_x4`）** 批量封装全部 32B 元数据头，再通过 `try_reserve_parallel_nonces` 将多段载荷分发至多核原地 `seal_reserved_inplace`；接收端 `tcp_reader_loop()` 先以 **~350 ns 顺序剥离最多 16 个连续 48B 加密帧头**获知各帧精确边界与隐式 Nonce，随即将最多 `16 × 32 KiB` ChaCha20-Poly1305 载荷交由多核在 `in.buf` 内原地并发 `open_reserved_to` 后单次 `::writev` 直散射出站。
2. **1 ns 满载直通绕过与 0.00% 空闲 CPU**：
   - 通过 `effective_cpu_count()`（Linux 读取 `sched_getaffinity` 严格尊重容器/cgroup 绑核，上限 `kMaxHelpers = 8`）按需懒创建 1 MiB 栈 `CompactThread` 协作者；同时将 `VlessRelayReactor` 与 `NativeRelayReactor` 自适应扩展至 `4..16` 分片（Linux UDP `SO_REUSEPORT` 扩展至 `1..8` 分片）。
   - 多连接跑满所有核心时，`idle_count_.load(relaxed) == 0` 在 **1 ns 内无锁退化为调用线程原地串行执行**，零队列积压、零上下文切换超订；突发间隙协作者仅做 ~100 µs `yield`/`pause` 热自旋保持 ~25 ns 唤醒延迟，随后休眠于条件变量（空闲 CPU **0.00%**），调用端等待亦在短自旋后自动回退条件变量以适配 cgroup CPU 配额节流。
   - **实测跃升**：本机回环 256 MiB 压测（裸 TCP `59.44 Gbps`）下，`REALITY + VLESS 空 flow` 达 **`29.60 Gbps`（`MaxRSS 6.11 MB`）**，`REALITY + VLESS Vision, 普通明文` 从原先受压塌陷的 `6.87 Gbps` 跃升至 **`33.60 Gbps`（`MaxRSS 7.81 MB`，提速 `4.89×`）**，`Mieru TCP` 单流达 **`17.13 Gbps`**。

---

## 5. 100% 线兼容下的传输控制论升级

代码参考：`src/protocols/mieru/bbr.hpp`、`src/protocols/mieru/inbound.cpp`。

对于在 UDP 或不可靠载体上自建可靠传输的协议（如 `mieru` UDP、`hy2` QUIC、用户态协议栈 `libkerlico-ipstack`），线格式仅约定序号、确认号与窗口字段，**发送端拥塞控制、丢包探测与接收端 ACK 调度完全是服务端单侧可透明升级的纯算法空间**：

1. **64-bit 纯定点 BBRv3 + 非阻塞读取预算源站自然反压**：
   - 全程 64-bit 定点整数运算（零浮点状态切换），3 槽 Kathleen Nichols `WindowedMaxFilter` $O(1)$ 追踪带宽峰值与 `min_rtt`，内置 `extra_acked`（补偿无线/GRO 突发聚合 ACK 造成的窗口欠发）与单轮丢包 `> 2%` 时的 `inflight_hi` 浅缓冲区保护。
   - **非阻塞预算反压（`query_downlink_budget_bytes`）**：下行转发前先向会话查询当前 `min(peer_wnd, bbr_cwnd) - inflight` 与 Pacing 令牌预算，**只从 `target_fd` 读取预算允许的字节数**。超出预算的数据直接留在内核 `target_fd` 的 `SO_RCVBUF` 中，由内核 TCP 协议栈自动向远端源站发出标准 TCP 窗口反压——**零线程 `futex` 睡眠、零用户态缓冲膨胀**。
2. **RFC 8985 RACK-TLP（尾丢包单包探测）**：针对突发流末尾最后 1~2 包丢失无后续包触发 DupACK 的经典痛点，挂载单次探测定时器 $\operatorname{PTO} = \operatorname{clamp}(\max(1.5\,\text{SRTT},\ \text{SRTT} + 2\,\text{RTTVAR} + 2\text{ms}),\ 15\text{ms},\ 200\text{ms})$，超时立即重发最高在途尾包一次且不惩罚 BBR 拥塞窗口，将弱网尾丢包 P99 恢复延迟从 `200~350ms` RTO 压至 `~1.5 RTT (30~60ms)`。
3. **RFC 9000 自适应 ACK 抽稀 + 反向数据捎带取消 + Reactor 私有无锁延迟 ACK**：慢启动期（前 64 包）每 2 包回一次 ACK 助推快速扩窗，稳态切换为每 **16 个连续按序包**或 `1.5ms` 才回一次独立 ACK（遇乱序间隙立即回 ACK），砍掉 **75%+** 反向控制包；反向发出任何数据包时自动捎带最新 `unack_sequence` 并取消待发独立 ACK；`1.5ms` 延迟队列完全保存在 Reactor 线程栈私有 `SmallVec` 中（零互斥锁、零定时堆抖动），且主循环通过 `next_timer_top_ns_` 原子快照跳过 99% 未到期批次的 `sessions_mutex_` 加锁。

---

## 6. OS 内核卸载、微聚合与零外部依赖 Linux `io_uring` 双后端

代码参考：`src/protocols/mieru/uring.hpp`、`src/protocols/mieru/inbound.cpp`、`src/core/socket_tune.hpp`、`src/server/main.cpp`。

### 6.1 定和随机切分 Padding 解锁 Linux `UDP_SEGMENT` (GSO) 与 `UDP_GRO`

- **问题**：抗审查协议常要求每包附加随机前/后缀 Padding；若各包随机后总字节长度不等，Linux 内核 `UDP_SEGMENT`（要求同批前 $N-1$ 个分片线长严格等于 `gso_size`）直接无法使用。
- **定和随机切分（Constant-Sum Random Split）**：对同批连续满载分片，取 $\text{prefix\_len} \sim \mathcal{U}[1, 8]$，并令 $\text{suffix\_len} = C - \text{prefix\_len}$（如 $C = 12$）。每个包内部密文起始偏移依然保持均匀随机，但整包线长恒定为同一 `gso_size`！
- **收益**：直接解锁 **61 KiB / 44 包单次 `sendmsg(UDP_SEGMENT)` 超数据报发送卸载**，1 Gbps UDP 下行系统调用从 **97,000 次/秒骤降至 ~2,200 次/秒**，将分段推迟至内核 GSO / 网卡硬件 TSO 层（遇不支持内核返回 `EINVAL`/`ENOPROTOOPT` 自动原子降级回 `sendmmsg`）；接收端对称开启 `UDP_GRO`，单次系统调用收上 64 KiB 超数据报后按 `gro_stride` 零拷贝切片直喂 8 路 AVX2 解密引擎。

### 6.2 自适应流式微聚合（`1.0 ms / 64 KiB`）且交互首包 `0 μs` 零延迟

通过测量相邻接收批次间隔（`<= 600 μs` 判定为活跃高速流）自适应切换：DNS / SSH / 网页首包等交互稀疏包**当场直刷，附加延迟严格为 `0 μs`**；仅在持续高速流下开启上限 `1.0 ms` 或 `64 KiB` 的 `::writev` 微聚合（配合 `kqueue` 微秒定时器或 Linux `ppoll` `timespec` 精确唤醒，避开传统 `poll()` 1ms 整数粒度浪费）。

### 6.3 连续多轮免轮询排空与 `SO_REUSEPORT` 跨平台铁律

- 单次 `recvmmsg(..., 64)` 读满全部 64 槽时，直接在用户态紧接循环最多 `4~8` 轮非阻塞排空，省去高压突发期无意义的 `epoll_wait`/`kevent` 往返；Reactor 线程自身更新定时器绝不写 `wake_pipe_` 自唤醒。
- **`SO_REUSEPORT` 平台铁律**：多 UDP 套接字 `SO_REUSEPORT` 并行分片**仅可在 `#ifdef __linux__` 下开启**（Linux 内核按四元组哈希分流）；macOS / BSD 的 `SO_REUSEPORT` 不做 UDP 四元组负载均衡，会把流量全部导向最后绑定的单个套接字！

### 6.4 零第三方依赖 Linux `io_uring` 原生 UAPI 双后端（`uring.hpp`）

不引入任何外部 `liburing` 库依赖，直接对接 Linux 稳定内核头文件 `<linux/io_uring.h>` 与 3 个系统调用（`setup`/`enter`/`register`）构建 **True Proactor `io_uring`** 引擎：在单线程独占环（`single_issuer == true`）上优先协商 Linux 6.1+ **`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`**（将全部软中断 `task_work` 推迟至本线程 `io_uring_enter(GETEVENTS)` 当场执行，彻底消除跨核 IPI 与 `task_work` 缓存行乒乓），并启用 **`IORING_REGISTER_FILES`（稀疏 Fixed Files 消除每次 I/O 原子 `fget`/`fput`）**、**`IORING_REGISTER_PBUF_RING`（L2 缓存驻留提供缓冲环）**、**多发 `IORING_OP_RECV` / `IORING_OP_RECVMSG`（支持 `UDP_GRO`）**与**波次合包异步 `IORING_OP_SENDMSG` / `IORING_OP_WRITEV`**；遇老内核 `< 6.0`、容器 `seccomp` 拦截（`ENOSYS`/`EPERM`）或 `KERLICO_NO_URING=1` 时按 `POLL_ADD_MULTI` $\to$ `POLL_ADD` $\to$ `epoll` **100% 无缝降级**。

任何协议接入 Proactor `io_uring` 时必须遵守以下经 Linux 6.12 实机检验的**十条硬准则**：

1. **`SINGLE_ISSUER | DEFER_TASKRUN` 线程绑定铁律**：Linux 6.0+ 启用 `IORING_SETUP_SINGLE_ISSUER` 时，内核在 `io_uring_setup()` 当下就把 `ctx->submitter_task` 永久绑定为**调用 `setup` 的线程**（`DEFER_TASKRUN` 同样强制要求 `SINGLE_ISSUER`）。若在主线程 `init` 再由工作线程 `io_uring_enter`，内核直接返回 `-EEXIST`！单线程 Reactor 的 `uring_.init(..., /*single_issuer=*/true)` **必须在工作线程入口函数内调用**，且在 `th.join()` 后立即关闭；而由互斥锁保护、允许不同线程轮流担任 Combiner 提交的 ring（如异步发送合并器）必须传 `single_issuer = false`（仅启用 `COOP_TASKRUN`）。
2. **`PBUF_RING` 仅用于无界明文流与自定界数据报，且总容量必须驻留单核 L2 缓存**：
   - **无界流（如 `target_fd` 下行）**：由服务端决定加密分片长度，使用 `32 × 16384B`（含 `64B`/`128B` 头尾预留空隙，总计 `~516 KiB` 恰好驻留单核 512 KiB L2 Cache）的 `PBUF_RING` + `IORING_OP_RECV | IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST`，内核直接写入最终偏移 $\to$ 原地 AEAD 加密 $\to$ 波次末尾用单次 **`IORING_OP_SENDMSG`（1..8 段 `iovec`）** 异步合包写出并在 CQE 回收全部 `bid`（**0 `::recv`、0 `::send`、0 `memcpy`、0 `fget/fput`**）。切忌写 `bufs[0].resv`（在 Linux ABI 中 `bufs[0].resv` 与 `ring->tail` 共用偏移 14~15！），且 `munmap` 必须在 `close(ring_fd)` 之后。
   - **自定界 UDP 数据报（如 `mieru` UDP 上行）**：使用 `IORING_OP_RECVMSG | IORING_RECV_MULTISHOT` + `64 KiB` `PBUF_RING` 直接解析 `io_uring_recvmsg_out`（含 `PeerKey` 与 `UDP_GRO` cmsg），彻底取代 `::ppoll()` + `::recvmmsg()`，并配合无系统调用 `while (cqe_ready())` 排空，实测令 1 Gbps UDP 上行 CPU 从 `50.26%~64.98%` 骤降至 **`39.03%~43.52%`**（**降低 `1.29×~1.49×`**）。
   - **有定界非 2 次幂帧的 TCP 流（如 `client_fd` 外层 TLS 1.3 `16406B` 上行）**：严禁强塞定长 `PBUF_RING`！因 `16448 mod 16406 = 42` 会引发模相位持续漂移，导致 99.75% 的包被迫额外拷入重组缓冲 `wbuf` 再拷贝发送（平白多烧 `2.5%~3.5%` User CPU）。定界流应直接收进 128 KiB `wbuf` 原地解密后 `writev` 散射直写。
3. **Linux 6.12 严禁对非阻塞套接字使用 `IORING_OP_SPLICE`**：Linux 内核 `io_splice()` 对 `IO_URING_F_NONBLOCK` 套接字不支持 `io_poll`，会无条件将每个请求抛给 `io-wq` 内核工作线程（`iou-wrk`）跨核调度（实测 500M Vision `innerTLS` 下行 Sys CPU 暴涨 **3.4×**，`4.5s -> 15.93s`！），且短 splice 会触发 `REQ_F_FAIL` 取消软链接 `IOSQE_IO_LINK`。内核管道直通必须保持 **`POLL_ADD_MULTI`（Fixed File）+ 用户态直调 256 KiB `::splice()`**。
4. **持久 `IORING_POLL_ADD_MULTI` 读/写拆分 + 满读接力排空（`carry_reads`）**：凡走轮询模式的 fd，必须将读监听与写监听拆为**两条独立请求**：① 读监听（及 `wake_pipe_[0]`）使用持久 **`IORING_POLL_ADD_MULTI`**（仅当 CQE 未置 `IORING_CQE_F_MORE` 时重挂；老内核返回 `-EINVAL` 自动原子降级）；② 写监听使用**一次性 `POLLOUT`**，触发排空后自动卸除，避免写背压开关时误拆重建持久读轮询。任何有上限读循环打满额度时必须推入 `carry_reads` / `requeue_read` 并与当轮 `on_cqe` 去重。
5. **单波次 `cq_head` 原子释放提交与缓冲对等**：消费 CQ 环时禁止每条 CQE 写一次 `__atomic_store_n(cq_head, ..., RELEASE)`，应通过 `for_each_cqe(...)` 一次读完当前 `[head, tail)` 波次后再单次发布 `cq_head` 与 `pbuf_ring->tail`。`io_uring` 批量读路径的每流缓冲大小必须**不小于** `epoll` 直读路径（TCP `64 KiB`、UDP `128 KiB`）。
6. **`O_NONBLOCK` 唤醒管道严禁用 `IORING_OP_READ`**：部分 Linux 5.x 内核对空非阻塞管道提交 `IORING_OP_READ` 会立即完成返回 `-EAGAIN` 导致死循环自旋；唤醒管道必须统一提交 **`IORING_OP_POLL_ADD(wake_fd, POLLIN)`**（开启 `IORING_POLL_ADD_MULTI`），就绪后非阻塞排空。
7. **双阶段 `IORING_OP_SENDMSG_ZC` DMA 钉页生命周期（`UringZcSlabTable`）**：零拷贝发送会产生**两条** CQE——首条带 `IORING_CQE_F_MORE` 仅表示内核入队，此时网卡 DMA 仍在直读用户态物理内存页，**绝不可释放或覆写该缓冲**！必须把 `RefWireSlabHandle` 保存在 `UringZcSlabTable` 槽位中，直至收到第二条带 `IORING_CQE_F_NOTIF` 的通知 CQE 方可释放引用；且仅对 `>= 16 KiB` 的大块缓冲或 GSO 超数据报开启 `SENDMSG_ZC`。
8. **微突发阈值门控（Micro-Burst Crossover）**：单会话或 1~3 条就绪流直接调 `::readv` / `::recv` / `::writev` / `::sendto`（配合载体 `tcp_cork` 合并写）更快；回退轮询模式下仅在 `>= 4` 条同载体就绪流时走批量 `IORING_OP_READV` / `IORING_OP_RECV`，上行在 `ucnt >= 2 && total_sqes >= 4` 时走 `io_uring` 合批，下行非 GSO 包在 `pcnt >= 12` 时走 `io_uring` 批提交。
9. **严禁开启 `IORING_SETUP_SQPOLL`**：虽然能消除 `io_uring_enter` 系统调用，但内核轮询线程会空转吃满 1 整核（100% CPU），与“同带宽最低 CPU”目标函数相悖。
10. **macOS 本机对 Linux 分支做 100% 编译校验**：通过 `PosixSimUringBackend` 在全平台单元测试双阶段 `F_MORE`/`F_NOTIF` 引用计数与多发 `POLL_ADD_MULTI` 不变式，并用 Zig/Linux 交叉编译零警告验证全部 `#ifdef __linux__` 分支。

### 6.5 进程级内存驻留与套接字基线调优

- **抑制 Linux 驻留内存虚胖与 TLB Shootdown 风暴（`src/server/main.cpp`）**：启动期自动设置 `prctl(PR_SET_THP_DISABLE, 1)`（禁止 `khugepaged` 将稀疏内存块合并为 2 MiB 透明大页导致 RSS 暴涨数倍）、glibc `mallopt(M_ARENA_MAX, 4)` + `mallopt(M_TRIM_THRESHOLD, 256 * 1024)` + `mallopt(M_MMAP_THRESHOLD, 512 * 1024)` 及 30s 周期 `malloc_trim(0)`——`>= 512 KiB` 超大突发缓冲释放即通过 `munmap` 归还 OS，而 `64~256 KiB` 高频数据面缓冲块留在可控 arena 内复用，避免 `M_MMAP_THRESHOLD = 64 KiB` 在多连接伸缩时触发高频内核 `mmap`/`munmap` 与跨核 TLB shootdown IPI 风暴。
- **TCP 套接字统一调优（`src/core/socket_tune.hpp`）**：统一开启 `TCP_NODELAY`、Keepalive（`45s/15s/4`）、`TCP_CONGESTION=bbr`（有 `tcp_bbr` 模块即生效，无需改宿主机全局 `sysctl`）与 `TCP_NOTSENT_LOWAT=128 KiB` 抗发送队列膨胀。

### 6.6 零依赖 Linux eBPF `SOCKHASH` 内核直通（`src/protocols/vless/sockmap.hpp`）

对于稳态退化为 1:1 裸 TCP 字节互导的连接（如 **VLESS XTLS-Vision `kCommandDirect`**），即使采用 `::splice()`，每个数据块仍需唤醒用户态线程、经过 pipe 并进出两次系统调用。Kerlico 在 `sockmap.hpp` 中内嵌 **20 条原生 `struct bpf_insn` 字节码**，直接经 `syscall(__NR_bpf, ...)` 加载 `BPF_MAP_TYPE_SOCKHASH` + `BPF_PROG_TYPE_SK_SKB`（`BPF_SK_SKB_STREAM_VERDICT`），零 `libbpf` 与运行期编译依赖：

- **`SO_COOKIE` 无冲突单表路由与禁 `SK_DROP` 防护**：以内核全局唯一 64-bit `SO_COOKIE` 为键双向写入 `sockhash[cookie(c)] = t`、`sockhash[cookie(t)] = c`，单次 `bpf_get_socket_cookie(skb)` + `bpf_sk_redirect_hash` 在内核中直接把 `sk_buff` 投递至对端发送队列；**字节码末尾强制返回 `SK_PASS`（绝不直接透传 `bpf_sk_redirect_hash` 未命中时的 `SK_DROP`）**，防止挂载/摘除两个 `bpf_map_update_elem` 之间的 3µs 窗口内抵达的 TCP 分片被静默吞噬导致内层 TLS `RECORD_LAYER_FAILURE`。配套 `BPF_MAP_TYPE_HASH` 通过 `BPF_STX | BPF_XADD` 原子累加收发字节，1s 定时器同步至 `TrafficCounters` 与空闲超时检测。
- **五条安全切换铁律**：① 仅在双向均进入 `kCommandDirect`、全部发送队列空闲且 `active_recv_gen == 0`（无在途异步 `IORING_OP_RECV`）时触发，且收到多发 `RECV` 的 `-ECANCELED` 完成事件时必须先非阻塞排空残余数据再尝试切入；② 挂载前必须先以 `ioctl(fd, FIONREAD) > 0` 结合 `poll(fd, POLLIN, 0)`（挂载前内核仍走标准 `tcp_ioctl`）确认双端 `sk_receive_queue` 无任何遗留预排队字节，而挂载后因 `tcp_bpf_ioctl` 仅看 `ingress_msg` 则必须用 `poll(POLLIN)` 检测；③ 挂载期间将两 fd 切为 `kEvCloseOnly`（仅监听 `POLLRDHUP | POLLHUP | POLLERR`，完全不监听 `POLLIN`），数据面用户态 **0 唤醒、0 系统调用**；④ `on_fd_event` 在 `sockmap_active_` 下必须严格校验 `(events & kEvErr) != 0` 后才摘除，忽略同批 `epoll_wait`/`ready_polls` 中残留的挂载前 `kEvRead`/`kEvWrite` 事件；⑤ 定时器死锁兜底在挂载满 `>= 1s` 且无字节进展但 `POLLIN` 就绪时触发摘除回落 `::splice()`。遇无 `CAP_BPF`/`CAP_NET_ADMIN` 权限或 `KERLICO_NO_SOCKMAP=1` 自动静默降级至 `::splice()`。
- **适用边界说明**：`mieru` 等私有加密/多路复用协议不具备 1:1 明文 TCP 形态，无法使用 `SOCKHASH` 或 `kTLS`；而标准云主机（无网卡物理 `tls-hw-tx-offload`）上的 Linux 软件 `kTLS`（`tls_sw`）实测反而慢于 BoringSSL AVX2 用户态 `12%~43%`（见反模式 #23），因此加密流继续保留 BoringSSL 零拷贝 Proactor 路径。

---

## 7. 向其他协议迁移的对照清单、避坑录与实测基线

### 7.1 仓库各协议可迁移优化落点速查表

优化其他协议时，先识别其属于**分层组合型协议**（优化共享载体层或 Mux 层即可惠及整族组合）还是**垂直一体型协议**（全栈定制内存管线与批处理），按表索骥：

| 目标模块 / 协议 | 优先检查并迁移的优化手段 |
|---|---|
| `vless`（REALITY / Vision / XHTTP / XUDP） | **已完成深度优化**（详见 §4.7 与 §7.4 实测基线）：① 公共快速容器（`src/core/fast_containers.hpp`）与机会主义多核并行密码池 `ParallelCryptoPool`（`src/core/parallel_crypto.hpp`）；② TLS 1.3 内联 `EVP_AEAD_CTX` + 序号批申领 `seal_inplace_at_seq`/`seal_two_into_at_seq`/`open_inplace_at_seq` 多核无锁并行 AEAD + `4..16` 自适应分片无线程 `VlessRelayReactor`（`256 KiB/64 KiB` 高低水位背压滞回、Vision 零分配 `seal_write_into` + 按 `8171B` 分块 `filter_tls` 速切 `kCommandEnd` 并当场销毁释放 `VisionCodec`/握手缓冲）；③ XHTTP `16375B` 对齐分片 + 严格执行 H2 `1.5 MiB` 接收流控窗口（违规立即 `GOAWAY(FLOW_CONTROL_ERROR)` 断连）+ `PacketUp` `2 MiB/8 MiB` 背压上限与 `DirectDataSink` 无线程转发；④ `CommandMux`/`XUDP` 零拷贝 `MuxFrameView` + 预编码二进制头 + TCP/UDP 双协议 `try_adopt_native_{tcp,udp}_fd` 零线程接管与不可变 `UserSnapshot` 无锁认证 |
| `ss2022 / ss` | ① TCP 流全面替换为 `AlignedRawBuf` + 下行预留 `[加密长度头 + Tag]` 空隙 `::readv` 直读原地 AEAD 封装（绕过 `EVP_AEAD_CTX` 临时开销）；② SIP022 定长加密头部在 UDP 高包率下可采用 4/8 路纵向转置多包 SIMD 批量开封包；③ UDP 收发路径全面对齐 Linux `UDP_GRO` / `recvmmsg` + 多轮免轮询排空 + 64 分片 `SimdReplayFilter` |
| `anytls / shadow-tls` | ① AnyTLS 多路复用子流接入 `NativeRelayReactor`（同会话分片亲和 + 多子流 `[7B 帧头 + 载荷]` 预留空隙 `::readv` + 会话级 `tcp_cork` 单次 TLS 记录刷写）；② 会话子流表从标准哈希表换为 `FlatHashMap` + `SmallVec` + 无锁裸指针快表，消除每帧 `shared_ptr` 原子争用与 `std::vector` 清零税 |
| `hy2` | ① 检查 `lsquic` UDP I/O 适配层：结合 `UDP_SEGMENT` (GSO) / `UDP_GRO` 与 `io_uring` 批量 `SENDMSG`（Salamander 混淆在 `AlignedRawBuf` / `RefWireSlab` 上 64-bit/SIMD 原地异或零额外缓冲）；② UDP 会话关联表采用定长二进制键 `FlatHashMap` 与 `NativeRelayReactor` 零线程 TCP 下游接管 |
| `wg / openvpn` + `libkerlico-ipstack` | ① 数据包缓冲池全面换用 `RefWireSlabPool` / `AlignedRawBuf`（预留外层 WG/OpenVPN 头尾空隙，IP 包从 `ipstack` 产出即位于最终密文偏移，原地直调融合汇编 AEAD）；② WG `counter` 防重放窗与 Peer 查找采用无锁代际裸指针快表 + Linux `UDP_GRO` / `io_uring` 批收发；③ `libkerlico-ipstack` TCP 发送端引入 64-bit 定点 BBRv3 / RACK-TLP 与 4 叉 `MicroTimerHeap` |
| `socks5` / `outbound` / `dns` | ① 非 Linux（macOS）或非 `splice` 转发路径复用 `NativeRelayReactor` / `AlignedRawBuf` 散射直通；② `socks5` UDP ASSOCIATE 接入 `recvmmsg`/`sendmmsg` 与 24B 二进制目标键；③ `dns` 缓存与并发上游查询保持定长栈缓冲与 `FlatHashMap` 零热路径堆分配 |

### 7.2 实战反模式与踩坑录（Anti-Patterns）

1. **热路径 `std::vector<uint8_t>(N)` 与大栈数组 `= {}`**：隐式 `memset(0)` 在百兆到千兆流量下轻松烧掉 `4%~10%` CPU，必须用 `AlignedRawBuf` 与按活跃槽位初始化的未初始化栈数组。
2. **误把单包 SIMD 当作短帧头最优解**：16B~32B 定长加密帧头在单包横向 SIMD 下浪费 75%+ 通道，高 PPS 瓶颈下必须做 4/8 路**跨包纵向转置 SIMD**（配合跨端口同密钥聚簇与 `1..3` 尾包掩码补齐）。
3. **x86 无差别开启 BMI2 `_pdep_u64`/`_pext_u64`**：必须在 CPUID 分派中剔除 AMD Family `<= 0x17`（Zen 1/Zen 2 微码慢指令）。
4. **`__attribute__((target("avx2")))` 内嵌 AVX2 Lambda**：GCC 与 Clang 均不向 Lambda `operator()` 传播 `target` 属性，必须提为顶层 `always_inline` + `target("avx2")` 函数。
5. **`IORING_SETUP_SINGLE_ISSUER` 跨线程初始化**：必须在真正调用 `io_uring_enter` 的那个工作线程内执行 `io_uring_setup`，否则 Linux 6.0+ 直接报 `-EEXIST`；多线程互斥共享的 ring 绝不可开 `SINGLE_ISSUER`。
6. **`O_NONBLOCK` 管道挂 `IORING_OP_READ`**：在 Linux 5.x 上可能立即返回 `-EAGAIN` 死循环，必须改用 `IORING_OP_POLL_ADD(POLLIN)`。
7. **`IORING_OP_SENDMSG_ZC` 首条 CQE 提前释放内存**：收到 `F_MORE` 时网卡 DMA 仍在读页，必须钉住 `RefWireSlabHandle` 直到收到 `F_NOTIF`；且仅对 `>= 16 KiB` 大块开启 ZC。
8. **小突发（1~3 包）强走 `io_uring` 批构造**：单包/双包微突发直接调 `::writev`/`::sendto` 更快，必须设微突发合批门限。
9. **macOS / BSD 对 UDP 开启 `SO_REUSEPORT`**：非 Linux 内核不会按四元组均衡分流 UDP，会令所有包坍缩到单 socket。
10. **输出字节指针漏标 `__restrict`**：`uint8_t*` 默认可别名一切类成员，漏标会阻断寄存器驻留与自动向量化。
11. **`in.buf` 紧缩 `memmove` 前未刷空零拷贝 `iovec`**：原地解密直指接收缓冲的散射切片必须在任何缓冲区滑动或覆写前刷空。
12. **`ASan + UBSan` 构建误用 `RelWithDebInfo`**：CMake 的 `RelWithDebInfo` 默认追加 `-DNDEBUG`，会把单元测试中 `assert(fn())` 整句剔除引发假空指针失败；Sanitizer 构建必须显式传 `-DCMAKE_BUILD_TYPE=""` 与 `-UNDEBUG`。
13. **HTTP/2 `16384B` 标准分片触发 TLS 1.3 9 字节碎记录倍增**：HTTP/2 默认 `MAX_FRAME_SIZE = 16384`，加上 9B H2 帧头后为 `16393B`，恰好比 TLS 1.3 单记录明文上限 `16384B` 多出 **9 字节**，导致每帧强制拆成 `16384B + 9B` 两条 TLS 1.3 记录，AEAD 运算与系统调用直接翻倍！将 XHTTP H2 DATA 分片上限对齐至 **`16375B`（`16384 - 9`）** 并单次 `seal_two_into` 打包最多 4 帧（`65500B`）一次 `::send()`，实测令 XHTTP `stream-one` 下行 CPU 直降 **3.63×~4.50×**（与裸 TCP+TLS 1.3 仅差 `0.2%`）。
14. **阻塞流读路径无条件先 `recv(MSG_DONTWAIT)` 再 `poll()` 反而劣化**：在限速/稳态流上读端常快于发端，无条件先发一次非阻塞 `recv` 几乎每次都命中 `-EAGAIN`，把原本 2 次系统调用（`poll + recv`）膨胀成 3 次（`recv(EAGAIN) + poll + recv`），实测 XHTTP 上行反而劣化 `+21%`！正确做法是在阻塞稳态读套接字上一次性设置 `SO_RCVTIMEO = 5s`，把稳态每次读压至 **1 次阻塞 `::recv()`**，兼顾超时检查与最低内核切换。
15. **事件驱动 Reactor 短读后继续循环必中冗余 `EAGAIN`**：在 `kqueue`/`epoll`/`io_uring` 可读回调中写 `for (round = 0; round < 4)` 连续读时，若某轮读出 `got < requested`，说明内核接收缓冲已被抽空，必须**立即 `break`**——若继续下一轮必多打一次无用的 `-EAGAIN` 系统调用（实测单这一处让 VLESS TLS 1.3 下行多烧 `~2%` Sys CPU）。
16. **Linux `kTLS` (`SOL_TLS`) 不可用于仍可能切换 `kCommandDirect` 的 Vision 连接**：Linux TCP 套接字一旦通过 `setsockopt(SOL_TCP, TCP_ULP, "tls")` 挂载 `kTLS` 即无法卸载；若 Vision 后续识别到内层 TLS 1.3 需切入裸流 `splice()` 直通则必须关闭外层加密，故 `kTLS` 绝不可在 Vision 过滤阶段提前挂载。
17. **共享线程池 `idle_workers_ == 0` 判定存在漏派发竞态**：当两个任务连续 `submit`（如 XHTTP `StreamUp` 紧接 `Download`）而首个被唤醒的工作线程尚未扣减 `idle_workers_` 时，仅判 `idle_workers_ == 0` 会误以为仍有空闲线程而不扩容，导致第二个任务饿死队列触发互锁。必须以 **`queue_.size() > idle_workers_ && total_workers_ < max_workers_`** 作为扩容条件。
18. **`shared_ptr` 回调捕获宿主对象引发隐蔽环形引用泄漏**：如 `FullConeUdpLeg::sub` 的 `send_fn_` 直接按值捕获 `shared_ptr<FullConeUdpLeg>` 或 Reactor 会话反向强持有 `MuxSubStream`，会形成永久内存环。回调反向引用宿主一律使用 `std::weak_ptr`，并强制以 macOS `/usr/bin/leaks --atExit` 守门验证 `0 leaks`。
19. **UDP 多路复用腿（XUDP）每包经过 `condvar` 会吃掉半数 Sys CPU**：500M 1200B UDP 约 `52,000 pps`，若每个数据包都要走 `mutex + ring + cv_.notify_one()` 唤醒专用转发线程再 `sendto`，每秒平白多出 5 万次 `futex` 系统调用。通过 `Outbound::dial_native` 的 `try_adopt_native_udp_fd` 零线程接管，上行由载体线程直发非阻塞 `::send(udp_fd)`、下行由 4 分片 Reactor 统一收包，单此一项将 500M XUDP CPU 从 `48.77%` 压至 `36.02%`（较官方 Xray `80.77%` 降低 **`2.24×~2.45×`**）。
20. **`io_uring` Reactor 用一次性 `POLL_ADD`、合批读缓冲减半或读写混绑单 `POLL_ADD` 会反不如 `epoll`**：实测发现三类隐蔽劣化：① 一次性 `POLL_ADD` 每包拆建 `io_poll`/`io_kiocb`；② `io_uring` 批量读每流缓冲设为 `32 KiB`/`64 KiB`（仅为 `epoll` `64 KiB`/`128 KiB` 的一半）且绕过 `tcp_cork` 立即 `writev`；③ 将 `POLLIN | POLLOUT` 合并进同一个 `POLL_ADD_MULTI` 请求，导致每次写背压开关都要 `POLL_REMOVE + POLL_ADD` 销毁重建持久读轮询。
21. **Linux 6.12 非阻塞套接字用 `IORING_OP_SPLICE` 会强制回退 `io-wq` 暴涨 3.4× Sys CPU**：内核 `io_splice()` 不支持 `io_poll`，对 `IO_URING_F_NONBLOCK` 套接字会直接抛入 `iou-wrk` 线程池跨核执行，500M Vision `innerTLS` 下行 Sys CPU 从 `~4.5s` 暴涨至 `15.93s`。直通管道转发必须走 `POLL_ADD_MULTI(FIXED_FILE)` + 直接 `::splice()`。
22. **定长 `PBUF_RING` 不可用于非 2 次幂定界 TCP 流（如 `16406B` TLS 1.3 上行）且容量超 L2 Cache 会引发缓存抖动**：`16448 mod 16406 = 42` 令 99.75% 上行包失去整记录零拷贝而退化为三重 `memcpy`（多烧 `+2.5%~3.5%` User CPU）；单分片 `PBUF_RING` 超过单核 512 KiB L2 Cache（如 `64 × 16.5 KiB = 1.05 MiB`）会额外引发 `+1.6%` L2 Miss。正确做法是**仅对无界流/自定界 UDP 使用驻留 512 KiB L2 的 `PBUF_RING`（`32 × 16 KiB`）并配合波次合包 `IORING_OP_SENDMSG`**，定界 TCP 上行继续直读 128 KiB `wbuf` 原地解密。
23. **无物理网卡 `tls-hw-tx-offload` 时，Linux 软件 `kTLS`（`tls_sw`）实测慢于 BoringSSL AVX2 用户态 `12%~43%`**：在 Linux 6.12（`AMD EPYC 7K62`，`generic-gcm-aesni-avx`）1 Gbps 同机压测中，`kTLS TX + splice` 消耗 `18.00%` 代理 CPU（高于 BoringSSL Proactor `io_uring` 的 `12.61%` 达 **43%**），`kTLS RX + splice` 消耗 `20.50%`（高于 BoringSSL 的 `18.32%`），原因是内核 `tls_sw` 需逐 16 KiB 记录分配 `struct tls_rec`、构造 `sg_table` 并执行 `kernel_fpu_begin()/end()` 保存恢复 FPU/YMM 现场。普通云主机严禁盲目开启软件 `kTLS`，仅在确认具备网卡硬件 kTLS 卸载或 `sendfile()` 静态页缓存直发时才具收益。
24. **Linux `SOCKHASH` 挂载不会唤醒 `sk_receive_queue` 已入队数据，且挂载后严禁热态立即摘除**：`bpf_map_update_elem` 只挂接后续新到达包的 `sk_data_ready`，若队列已有未读字节（尤其在 `io_uring` 多发 `RECV` 刚完成 `-ECANCELED` 取消瞬间）会令请求-响应/回显流死锁；挂载**后**内核切换至 `tcp_bpf_ioctl(FIONREAD)` 与 `tcp_bpf_recvmsg(MSG_PEEK)`（仅检查 `psock->ingress_msg`，会误报 `0` / `EAGAIN`），而挂载**前**仍为标准 `tcp_ioctl`。正确做法是：收到 `-ECANCELED` 先非阻塞排空双端，挂载**前**用 `ioctl(fd, FIONREAD) > 0 || poll(fd, POLLIN, 0) > 0` 双重确认 `sk_receive_queue` 为空，挂载**后**绝不热态摘除，仅靠 1s 定时器无进展 + `poll(POLLIN)` 兜底回落 `::splice()`。
25. **`io_uring` 多发 `IORING_OP_RECV` 暂停重挂严禁重叠或按 `gen` 丢弃已收 TCP 数据，关套接字前须 `::shutdown(SHUT_RDWR)`**：多发 `RECV` 在 `ASYNC_CANCEL` 生效前若已完成读取，字节已从 TCP 接收队列永久消费，绝不可因 `recv_gen` 递增而丢弃；须用 `active_recv_gen` 串行化取消与重挂。且在异步取消 CQE 落地前 `::close(fd)` 不会立即发出 TCP FIN，析构/关闭时须先 `::shutdown(fd, SHUT_RDWR)` 并在 `close_owner_on_shard` 立即 `submit_now()` 刷出取消请求。
26. **`SOCKHASH` `bpf_sk_redirect_hash` 绝不可直接返回 `SK_DROP`，且须隔离同批旧 `epoll` 事件与短龄定时器摘除**：`attach_pair` 写入首个 socket 与第二个 socket 之间存在 ~3µs 空窗，公网 1500B MTU 下多片 TLS 记录（如 `ServerFinished`/`NewSessionTicket`）在此窗口抵达会查表未命中；若直接返回 `bpf_sk_redirect_hash` 的 `SK_DROP` 会静默吞掉已 ACK 的 TCP 字节引发 `SSL: RECORD_LAYER_FAILURE`，字节码末尾必须统一置 `r0 = SK_PASS`。同时 `on_fd_event` 在 `sockmap_active_` 下必须过滤 `(events & kEvErr) == 0`（忽略同批 `epoll_wait` 中挂载前已快照的 `EPOLLIN`/`EPOLLOUT`），且 `on_timer` 兜底摘除须要求挂载满 `>= 2s` 且连续 2 次无进展。
27. **Linux `io_uring` 严禁对 TCP `POLLOUT` 使用 `IORING_POLL_ADD_MULTI`**：Linux `tcp_write_space()` 仅在 `tcp_poll()` 置位 `SOCK_NOSPACE` 后才会唤醒写等待队列；`POLLOUT` 一旦设为 multishot，后续 `::splice()`/非阻塞写再遇 `EAGAIN` 时内核不再重新调用 `tcp_poll()`，`SOCK_NOSPACE` 永不置位从而造成永久写死锁（`send timeout`）。`POLL_ADD_MULTI` 仅适用于 `POLLIN`，**`POLLOUT` 必须始终为 one-shot（`multishot=false`）**；且同波次多个 `POLLIN` `POLL_ADD_MULTI` CQE 必须按 fd 合并去重（`ready_polls`）消除冗余 `::recv(EAGAIN)` 风暴。
28. **真实公网 1500B MTU 下，同步阻塞 `IORING_OP_WRITEV` 与冗余异步 `SendOp` 反而劣化 Sys CPU**：在 `PBUF_RING` 原地封装完成后，对阻塞 `carrier_fd` 走同步 `IORING_OP_WRITEV + submit_and_drain_matching` 或对非阻塞小波次走二次异步 `IORING_OP_SENDMSG` (`SendOp`) 都会引入额外 `io_uring_enter`/`io-wq` 抛转与二次 CQE 往返；直接由分片线程发非阻塞 `::sendmsg` / `::writev` 并同 tick 回收 `PBUF_RING` 槽位，实测令公网 Mieru TCP 下行 `io_uring` 代理 CPU 从 `23.19%` 降至 **`15.98%`**（整机 CPU `53.77% -> 36.59%`），VLESS `rawTCP` 下行整机 CPU 从 `42.50% -> 37.13%`；同时务必检查 `update_entry_events` 不得重复调用 `register_fixed_fd`（否则会快速泄漏全部 512 固定文件槽并引发 `IORING_REGISTER_FILES_UPDATE` 锁风暴）。
29. **公网跨主机入口快于出口时，过大的 H2 接收窗口会直接转化为服务端 RSS 虚胖**：XHTTP `kAdvertiseWindow = 16 MiB` 在回环测不出问题，但在公网 `1.23G -> 932M` 速率失配下会让 4 流在 `target_tx_pending_` 堆积出 `54.5 MB` RSS（超过 Xray）。将其收紧至 **`1.5 MiB`（对齐 `2 MiB` 幂次 `ContiguousByteRing` 上界不触发翻倍到 `4 MiB`）** + `256 KiB` 阈值 + `<= 512 KiB` 低水位增量返窗，满速 933 Mbps 下 RSS 压至 **`22.6 MB`**（不到 Xray `44.6 MB` 的一半）。
30. **真实公网 UDP 下行必须按默认客户端 `net.core.rmem_max=212 KiB` 控制微突发与纳秒步调**：在回环下 `131 KiB`（104 包）单流突发毫无压力，但公网 4 流并发瞬时倾泻 `524 KiB` 会瞬间冲爆标准 Linux 客户端的 `212 KiB` `SO_RCVBUF` 造成 **12% 丢包（61.5 万 `RcvbufErrors`）** 与吞吐塌陷。将单流下行预算压至 `<= 24` 包（`32 KiB`、`400µs` pacing 提前窗、`500µs` 突发量子），并在 `epoll` 端对 `< 10ms` 步调等待接入 Linux 5.11+ `epoll_pwait2` 纳秒超时，实测客户端 `RcvbufErrors` 骤降 **8×**（`12% -> 1.5%`），公网 Mieru UDP 下行吞吐提升 **`+54%`**。
31. **`io_uring` 多发 `RECV` 在提交 `ASYNC_CANCEL` 前先 `commit_pbuf_tail()` 归还缓冲 + 无上限读循环会直接引发服务端爆内存（OOM）**：当下游套接字命中 `EAGAIN` 触发发送环堆积时，若在 `submit_and_wait` 中循环消费新产生的 `c_tail` 且先把 `PBUF_RING` 槽位归还内核而未将 `IORING_OP_ASYNC_CANCEL` 立即 `submit_now()`，高速上游会在单次事件循环内源源不断填满新 PBUF 并灌入 `ContiguousByteRing` 直至 OOM！正确做法：① `submit_and_wait` 每次仅消费入口单次快照 `c_tail`；② 存在待取消多发 `RECV`（`has_pending_cancels_`）时**必须在 `commit_pbuf_tail()` 之前先 `submit_now()` 刷出取消 SQE**；③ 严格施加 `256 KiB / 64 KiB` 高低水位读暂停滞回；④ `on_fd_event` 必须先处理 `kEvWrite` 排空挂起密文再处理 `kEvRead`（严防新加密 TLS 1.3 记录越过挂起记录引发 `BAD_RECORD_MAC`），且绝不对仍处于 `proactor_recv_mode` 的 fd 混调同步 `::recv`。
32. **Vision 大块普通明文整缓冲只做 1 次 `filter_tls` + `std::vector` 封包分配会导致吞吐断崖与内存受压（`6.87 Gbps 受压 -> 33.60 Gbps`）**：若对单次 `128 KiB` 明文写入仅扣减 1 次 `packets_to_filter`（而非与 Xray `ReshapeMultiBuffer(8171) + XtlsFilterTls` 一致地按 `<= 8171B` Vision 块逐块过滤），大流前 ~1 MiB 都会被困在慢速 `Path C` 拆块填充与 `std::vector` 分配清零中；叠加 `M_MMAP_THRESHOLD = 64 KiB` 会触发高频 `mmap`/`munmap` 页表锁争用。改为非 TLS 流按 `8171B` 块逐块过滤（首个 `128 KiB` 写在第 8 块即发出 `kCommandEnd`）、零分配 `VisionCodec::seal_write_into`、Reactor 在 `unpad_finished()` 当轮立即跳出慢路径切入 16 记录并行原地解密 `Path B`，并在双向退出填充后立即 `vision_.reset()` 释放全部缓冲，本机 `REALITY + VLESS Vision, 普通明文` 吞吐跃升至 **`33.60 Gbps`（`MaxRSS 7.81 MB`）**。
33. **HTTP/2 未强校验接收流控窗口或 `PacketUp` 直写通道无上界背压会被快生产者打爆内存**：① `H2Connection` 不仅要通告 `1.5 MiB` 窗口，必须在收到每帧 `DATA` 时严格校验 `raw_data_len <= conn_recv_window` 与 `st->recv_window`（违者立即回 `GOAWAY(FLOW_CONTROL_ERROR)` 并主动关闭底层传输），且流以任意方式关闭擦除（不仅 `RST_STREAM`，也包含 HTTP `413/400` 提前发完响应进入 `sent_eof && recv_eof`）时必须将 `st->recv_buf` 未读残余字节归还 `conn_recv_window`；② XHTTP `PacketUp` 并发 POST 线程灌入 `VlessXhttpReactorSession::push_uplink_direct` 时必须施加 `2 MiB` 条件变量软背压（反压 HTTP POST 响应从而限制客户端并发窗口）与 `8 MiB` 硬熔断上限，配合 `accept` 握手在途上限 `kMaxInflightHandshakes = 2048` 彻底封死慢下游/洪泛 OOM 路径。
34. **ARMv8.3+（Apple Silicon / Neoverse `FEAT_LRCPC`）混用 `seq_cst` 写与 `acquire` 读会触发硬件 Store-Load 重排漏唤醒**：在 ARMv8.3+ 上，`store(memory_order_seq_cst)` 编译为 `STLR`，而 `load(memory_order_acquire)` 编译为 RCpc 指令 `LDAPR`——硬件架构明确允许 **`STLR(A = 1)` 与紧随其后的 `LDAPR(B)` 发生 Store-Load 乱序**！在双标志睡眠/唤醒协议（如 `sleeping` / `has_work`、`caller_waiting` / `done`）中混用二者会导致工作线程永久漏掉唤醒信号死锁。双边标志必须统一使用 `memory_order_seq_cst` 并显式插入 `std::atomic_thread_fence(std::memory_order_seq_cst)`（`DMB ISH` / `MFENCE`），且在持有同一互斥锁下执行 `cv.notify_one()`。
35. **延迟首包请求头等待（`header_cv_`）与套接字 `write_mutex_` 共锁会在超大首包并发读写下引发全双工死锁**：当客户端流（如 `VlessClientTcpStream`）把首包请求头延迟至首次 `write()` 合并发送时，若 `read()` 在 `write_mutex_` 上等待 `req_header_pending_` 清零，而并发首次 `write(>= 256 KiB)` 持 `write_mutex_` 阻塞在内核 `send()` 等待对端回显排空接收窗，`read()` 将永远拿不到锁去读取回显数据。必须以独立的轻量 `header_mutex_` 保护延迟头状态，并在进入阻塞套接字 I/O **之前**先行摘取请求头、清零标志并唤醒 `header_cv_`。
36. **`io_uring` Reactor 读写轮询与多发 `RECV` 共用单个代际号 `uring_gen`，或在 `submit_and_drain_matching` 同步批中提交阻塞套接字 I/O**：每次一次性 `POLLOUT` 写背压事件触发或重挂都会递增共用代际号，导致同一描述符上仍存活的 `POLL_ADD_MULTI(POLLIN)` 或多发 `RECV` 完成事件被误判为旧代丢弃而永久假死；同时对未设 `O_NONBLOCK` 的载体套接字提交批量 `IORING_OP_READV`/`SENDMSG` 若不显式传 `MSG_DONTWAIT`，一旦对端慢读便会阻塞整个 Reactor 分片线程。必须按事件维度拆分为独立的 `uring_read_gen`、`uring_write_gen` 与 `uring_active_recv_gen`，且同步批套接字操作统一带 `MSG_DONTWAIT`。
37. **企业级 Linux 发行版（`glibc 2.25..2.35`，如 RHEL 8/9、Ubuntu 20.04/22.04）`pthread_cond_signal` (`notify_one()`) 存在上游 G1/G2 组窃取漏唤醒缺陷（`glibc BZ #25847`）**：在 `Linux 5.14 + glibc 2.34` 实机压测中复现证实，高频工作池与会话队列连续两次 `cv_.notify_one()` 可能因 glibc 条件变量双等待组切换竞态唤醒 **0 个** 正在 `cv_.wait` 中睡眠的线程，引发确定性挂死。服务端线程池与协议层条件变量统一改用 **`notify_all()` (`pthread_cond_broadcast`)**——单等待者场景下内核仅唤醒该唯一线程零额外开销，多等待者池场景下同时根除 `BZ #25847` 漏唤醒与突发排队饥饿。
38. **UDP 可靠传输客户端在 `flights_.empty()` 静默等待期不发幂等保活探测，会撞上公网 30s NAT `nf_conntrack` 超时且无法感知死对端**：当客户端发完请求并收齐 ACK（重传窗归零）转入等待远端响应阶段时，若完全静默不发包：① 超过 30s 静默期会被公网有状态防火墙/NAT 老化回收 UDP 映射表项导致回包黑洞；② 若远端进程已崩溃或端口关闭，因无出站 UDP 包触发 `ICMP Port Unreachable`，已连接 UDP 套接字永远收不到 `ECONNREFUSED`，只能阻塞至完整会话空闲超时。客户端在已打开且 `flights_.empty()` 的 UDP 会话上以 `5s` 周期发送 0 字节幂等 `AckClientToServer`（**不刷新** `last_activity_ns_` 以严格保留 60s 空闲回收语义），既保活公网 NAT 状态又能在对端死亡时毫秒级触发 `ECONNREFUSED` 快速失败。
39. **HTTP/2 流在双向 `END_STREAM`（`sent_eof && recv_eof`）达成瞬间清空 `recv_buf`，会在高 RTT 公网半关闭场景截断尾部 `16~64 KiB` 数据**：客户端写完大流立即调 `close_write()`（`sent_eof = true`）后，在 70~180ms 跨洋链路上服务端最后数帧回显 `DATA` 与 `END_STREAM` 常在同一 TCP 突发内被 H2 读线程连续收完；若 `maybe_erase_stream_locked` 在 `sent_eof && recv_eof` 时无条件执行 `recv_buf.clear()`，会在应用读线程最后一次 `read_body` 之前直接抹掉未读尾块造成静默截断（`premature EOF`）。正确做法是：**仅在 `st->reset` 异常重置时清空 `recv_buf` 并退窗**；正常 `sent_eof && recv_eof` 仅从活跃流表摘除 ID 而保留 `H2StreamState::recv_buf` 供消费者读尽（若消费者未读尽即析构 `~H2Stream()` 再兜底退还 `conn_recv_window`）；同时 `refund_send_window` 退还未用预留发送窗时必须唤醒同连接多路复用（如 Xray XMUX）下等待 `conn_send_window` 的兄弟流回调。
40. **零拷贝 `DirectDataSink` 交接期先放锁再刷预读缓冲，或 `PacketUp` 多线程锁外并发调 `sink`，会在 `32 KiB` 交接边界引发字节乱序**：当 XHTTP 流从握手期缓冲读切换至无线程 `direct_sink` 直写时，若 `set_direct_data_sink` 在释放 `H2Connection::mutex` 后才由调用方把摘出的 `buffered_out` 写入 `target_fd`，另一核上的 H2 读线程会抢先触发 `direct_sink(next_frame)` 插队写入（在首读 `32768B` 扣除 `26B` VLESS 头的 `32742B` 偏移处确定性触发字节错位）；同理 `PacketUp` 多工作线程锁内递增 `next_seq` 后在锁外并发调 `sink` 亦会因调度抢占乱序。必须在会话内以 `uplink_serial_mu_` 原子包裹 `set_direct_data_sink` 与 `buffered_out` 刷出全过程，并在 `XhttpSessionLane` 采用单排空者状态机（`sink_draining`）保证分片上行严格按序投递。
41. **入站析构期在 `accept_thread.join()` 之前提前 `::close(listen_fd)` 既构成 C++ 数据竞争，也会触发内核 FD 复用竞态**：若析构线程在 `accept_thread.join()` 前先执行 `::close(listen_fd)` 并改写 `listen_fd = -1`，不仅与 `serve()` 循环读取 `listen_fd` 形成 `ThreadSanitizer` 数据竞争，同一微秒内进程其他线程新建的套接字还可能被内核分配到同一整数 FD，导致尚未退出的 `::poll` / `::accept` 误操作新描述符。必须以 `std::atomic<int>` 持有监听 FD，析构时先置 `stopping = true` 并调用 `::shutdown(lfd, SHUT_RDWR)` 唤醒阻塞系统调用，**待 `accept_thread.join()` 彻底返回后再调用 `::close(lfd)`**。
42. **阻塞 TLS 读不能按已消费的尾游标扩容**。REALITY 双端原先只在尾部不足约 16 KiB 时紧缩，却在尾部不足 64 KiB 时申请扩容。这两个阈值之间的短读会复制整个已消费前缀并反复翻倍。完整记录全部消费后最多只剩一条残帧。在尾部不足一条最大记录（5 + 16640 B）时只移动残帧，`recv` 只用剩余空间；缓冲只在大块读取时一次扩到 256 KiB 上限，不为保留已消费前缀扩容。区分进程 `VmHWM` 和 cgroup `memory.peak`，并用固定容量断言捕获增长。单看连接结束时的泄漏报告会漏掉这类问题。
43. **同一 TCP 方向只保留一个读取者**。VLESS 的 `POLLOUT` 回调若在 `PBUF_RING` 波次结束前同步 `readv`，后封装的 TLS 记录会越过已经排队的记录，导致接收端校验失败。即使 `-ENOBUFS` 后尚未重挂，仍由多发 `RECV` 取数。可写通知只排空积压并恢复读兴趣。切换直通须等待取消完成并刷完在途数据，半关闭也要检查整个发送队列。
44. **短 `splice` 不能证明 TCP 队列已空**。管道的页槽可能先于请求字节数耗尽。`io_uring` 多发 `POLLIN` 不保证为余下字节再发一次通知。直通读应持续到 `EAGAIN`、EOF 或写背压，达到每轮预算则放回 `carry_reads`。排查挂起时同时查看两端接收队列和读线程栈。
45. **按协议版本选择 TCP 分片大小**。经典 SS 的长度字段只用 14 位，SIP022 可用完整 16 位。65,264 B 的一次写入在 SS2022 中可以只封一帧。收发缓冲要容纳最大载荷、首包盐、头和认证标签，剩余空间足够时直接追加。原生阻塞 TCP 下行用 `SO_RCVTIMEO` 保留空闲检查，省去每次读取前的 `poll`。
46. **`shutdown` 和 `close` 的时机不同**。SOCKS UDP 的接收线程可能已从 `poll` 获得旧 fd。退役时先阻止新发送，唤醒并 `join` 接收线程，最后 `close`，防止旧线程读走复用该 fd 的新套接字上的数据。

### 7.3 验证纪律与 `mieru` 优化实测收益标尺

每次深度优化提交前必须通过四道验证门槛：

1. **全量协议回归**：`ctest --test-dir build --output-on-failure` 全部通过（覆盖短读、半关闭 `EOF`、重放拦截、时间窗切换、乱序/丢包恢复与跨实现互通测试向量）。
2. **内存与描述符零泄漏**：macOS `/usr/bin/leaks --atExit` `0 leaks` + 高并发建连/断连压测前后活动 fd 数严格归零。
3. **未定义行为与并发数据竞争**：独立临时目录分别构建 `-fsanitize=address,undefined -fno-omit-frame-pointer -UNDEBUG` 与 `-fsanitize=thread -fno-omit-frame-pointer -UNDEBUG`（注意 `RelWithDebInfo` 默认注入 `-DNDEBUG` 会抹掉测试 `assert()` 副作用，必须显式加 `-UNDEBUG`）跑通全套单测与边界畸形帧/并发析构压测（本机压测统一加 `nice -n 15` 与限速，构建目录避开 Spotlight 索引路径）。
4. **同机受控 A/B 压测**：固定 `100M / 200M / 500M / 1000M × TCP/UDP 上下行` 阶梯（每档 10s），同时采集吞吐、`User CPU%`、`Sys CPU%` 与 `MaxRSS`。

作为后续其他协议优化的参考标尺，上述方法体系在 Linux 6.12 实机（`4C AMD EPYC 7K62` AVX2，对比上游官方 `mita v3.41.0`，每档 10.0s 双向 8 流）取得的终态收益如下：

| 场景 | 上游官方 `mita v3.41.0` | `kerlico v2.3.0 (epoll)` | `kerlico v2.3.0 (io_uring)` | 核心代际收益 |
|---|---|---|---|---|
| **TCP 下行 1000M** | `1000.9 Mbps` / CPU `40.70%` (`27.3u+13.4s`) / `18.5 MB` | `1001.1 Mbps` / **CPU `15.90%`** (`7.0u+8.9s`) / `12.6 MB` | `1001.2 Mbps` / **CPU `16.30%`** (`7.0u+9.3s`) / `12.9 MB` | **总 CPU 降低 `2.56×`（用户态 CPU 降低 `3.90×`）** |
| **TCP 上行 1000M** | `1001.4 Mbps` / CPU `38.30%` (`25.2u+13.1s`) / `24.4 MB` | `1001.2 Mbps` / CPU `17.50%` (`8.9u+8.6s`) / `12.8 MB` | `1001.3 Mbps` / **CPU `16.30%`** (`8.2u+8.1s`) / **`12.9 MB`** | **总 CPU 降低 `2.35×`，内存降低 `1.89×`** |
| **UDP 下行 500M** | `495.9 Mbps` / CPU `84.90%` (`61.2u+23.7s`) / `20.8 MB` | `492.4 Mbps` / CPU `24.00%` (`12.2u+11.8s`) / `13.6 MB` | `493.8 Mbps` / **CPU `22.10%`** (`12.2u+9.9s`) / **`13.7 MB`** | **总 CPU 降低 `3.84×`（用户态 CPU 降低 `5.02×`）** |
| **UDP 上行 1000M** | 触顶 `692.3 Mbps` / CPU `128.70%` / `112.5 MB` | `882.5 Mbps` / CPU `63.00%` / `13.3 MB` | **`1001.1 Mbps`** / **CPU `56.10%~62.80%`** / **`13.0 MB`** | **唯一跑满 1 Gbps（吞吐 `+44.6%`），单位带宽能效 `3.0×~3.3×`，内存降低 `8.6×`** |

> **True Proactor `io_uring` 升级补充实测（Linux 6.12 同机 1 Gbps A/B）**：将 `mieru` 与 `vless` 升级为 **Fixed Files + L2 驻留 `PBUF_RING` + 多发 `IORING_OP_RECV` / `IORING_OP_RECVMSG`（`UDP_GRO`）+ 波次合包 `IORING_OP_SENDMSG` / `IORING_OP_WRITEV`** 后：① 高 PPS 场景优势显著放大——**`mieru` UDP 1 Gbps 上行压至 `39.03%~43.52%`**（同机 `epoll` `50.26%~64.98%`，**CPU 降低 `1.29×~1.49×`**，较 `v2.3.0` `56.1%~62.8%` 再降 **`1.44×`**，较上游 `mita` 单位带宽能效提升 **`>4.5×`**）；② 低系统调用频次的大流 TCP 回环场景（64 KiB/128 KiB 单次读已将系统调用压至 `2k~4k/s`，剩余 90%+ Sys CPU 为内核 TCP/IP 协议栈本身），Proactor `io_uring` 与 `epoll` 处于同一物理地板：`mieru` TCP 下行 1G `14.64%~15.64%`（Sys 降至 `8.07s` vs `9.06s`），VLESS `rawTCP` 下行 1G **`12.61%~13.27%` vs `13.11%~13.77%`**、Vision `innerTLS` 上行 1G **`7.95%` vs `8.12%`**。

### 7.4 `vless` 深度优化实测收益标尺（Linux 6.12 对比官方 `Xray 26.12.22`）

同机 Linux 6.12（`4C AMD EPYC 7K62`）下，统一由官方 **`Xray 26.12.22 (go1.27.5 linux/amd64)`** 客户端驱动（同步证明 100% 真实线格式互通），对比服务端官方 `Xray 26.12.22` 与 `kerlico-server`（`io_uring` 默认后端与 `KERLICO_NO_URING=1` `epoll` 对照，4 并发流稳态限速，全 30 组测试点 Kerlico 全部领先，内存降低 **3.8×~4.9×**）：

| 协议与场景 | 带宽档位 | 官方 `Xray 26.12.22` 服务端 | `kerlico (epoll)` | `kerlico (io_uring + splice)` | 核心收益（`io_uring` vs 官方 Xray） |
|---|---|---|---|---|---|
| **Vision innerTLS 下行 (`splice`)** | 1000M | `1009.3 Mbps` / CPU `13.54%` (`1.99u+11.55s`) / `40.3 MB` | `1008.9 Mbps` / `10.15%` (`0.60u+9.56s`) / `8.4 MB` | **`1009.2 Mbps` / `9.76%` (`0.80u+8.96s`) / `8.5 MB`** | **总 CPU `1.39×`（User `2.49×`），内存 `4.74×`** |
| **Vision innerTLS 上行 (`splice`)** | 1000M | `1000.4 Mbps` / CPU `16.11%` (`4.18u+11.94s`) / `41.1 MB` | `1000.5 Mbps` / `7.95%` (`0.40u+7.55s`) / `8.4 MB` | **`1000.4 Mbps` / `8.55%` (`0.60u+7.95s`) / `8.5 MB`** | **总 CPU `1.89×`（User `6.97×`），内存 `4.84×`** |
| **Vision rawTCP 下行 (外层 TLS 1.3)** | 1000M | `1006.7 Mbps` / CPU `24.69%` (`9.76u+14.93s`) / `40.7 MB` | `1006.5 Mbps` / `14.34%` (`4.38u+9.96s`) / `9.2 MB` | **`1006.7 Mbps` / `13.74%` (`4.18u+9.56s`) / `9.3 MB`** | **总 CPU `1.80×~2.00×`（User `2.33×`），内存 `4.38×`** |
| **Vision rawTCP 上行 (外层 TLS 1.3)** | 1000M | `1000.4 Mbps` / CPU `27.27%` (`10.15u+17.12s`) / `41.3 MB` | `1000.5 Mbps` / `18.31%` (`5.77u+12.54s`) / `9.6 MB` | **`1000.3 Mbps` / `18.32%` (`5.97u+12.35s`) / `9.7 MB`** | **总 CPU `1.49×`（User `1.70×`），内存 `4.26×`** |
| **XHTTP `stream-one` 下行** | 1000M | `1006.8 Mbps` / CPU `50.59%` (`24.50u+26.09s`) / `43.8 MB` | `1006.9 Mbps` / `14.34%` (`4.98u+9.36s`) / `9.9 MB` | **`1006.7 Mbps` / `13.94%` (`5.38u+8.56s`) / `10.3 MB`** | **总 CPU `3.63×~4.50×`（User `4.55×`），内存 `4.25×`** |
| **XHTTP `stream-one` 上行** | 1000M | `1000.3 Mbps` / CPU `61.30%` (`30.85u+30.45s`) / `43.8 MB` | `1000.1 Mbps` / `24.69%` (`6.37u+18.32s`) / `11.2 MB` | **`1000.3 Mbps` / `23.07%` (`6.17u+16.91s`) / `11.3 MB`** | **总 CPU `2.66×`（User `5.00×`），内存 `3.88×`** |
| **XHTTP `packet-up` 上行** | 500M | `500.4 Mbps` / CPU `25.27%` (`14.93u+10.35s`) / `55.7 MB` | `500.3 Mbps` / `16.73%` (`4.18u+12.55s`) / `15.8 MB` | **`500.4 Mbps` / `16.33%` (`4.58u+11.75s`) / `14.6 MB`** | **总 CPU `1.55×~2.32×`（User `3.26×`），内存 `3.82×`** |
| **Vision XUDP (`CommandMux`) 上行** | 500M | `499.8 Mbps` / CPU `80.77%` (`27.85u+52.92s`) / `41.7 MB` | `499.9 Mbps` / `34.84%` (`6.57u+28.27s`) / `9.0 MB` | **`500.0 Mbps` / `36.02%` (`7.96u+28.06s`) / `9.1 MB`** | **总 CPU `2.24×~2.45×`（User `3.50×`），内存 `4.58×`** |

> **Linux eBPF `SOCKHASH` 内核直通升级实测（Linux 6.12，官方 Xray 客户端驱动）**：在 Vision `kCommandDirect` 启用零依赖原生 eBPF `SOCKHASH`（`BPF_SK_SKB_STREAM_VERDICT` + `SO_COOKIE` + 原子字节统计）后：① **1000M Vision `innerTLS` 代理进程自身 CPU 从 `8.61%~10.12%`（Xray `14.43%~16.24%`）骤降至 `0.00%~1.83%`**（`RSS 6.8~7.2 MB` 较 Xray 降低 **`5.7×`**，整机 VM CPU 上行从 Xray `72.38%` 降至 **`63.61%~63.92%`**）；② 在更贴近真实公网 MTU 的 **16 流 `1400B` 分包 500M 压测**中，`eBPF SOCKHASH` 不仅将代理进程 CPU 从 `67.66%` 压至 **`0.00%`**，更将**整机 VM 总 CPU 从 `156.99%` 直降至 `121.33%`**（净省 `35.66%` 整机 CPU，内核 `softirq` 亦从 `55.66%` 降至 `48.33%`）。同时实测证伪了无硬件 kTLS 卸载网卡上的软件 `kTLS`（见反模式 #23：`kTLS TX + splice` `18.00%` 慢于 BoringSSL `12.61%` 达 43%）。

### 7.5 东京三机真实公网 1 Gbps 跨主机实测（零回环，MTU 1500）

拓扑：`Host 1 (aws-tyo, 2C Xeon 8259CL, Linux 6.12, 官方 Xray 26.12.22 / 官方 Mieru 客户端)` ↔ 2.29 ms 公网 ↔ `Host 2 (gomami-tyo, 2C AMD EPYC 7K62, Linux 7.1.6, 被测服务端)` ↔ 1.15 ms 公网 ↔ `Host 3 (nobrand-tyo, 1C AMD EPYC 7542, Linux 7.1.9, 远端真实源站)`。裸公网 4 流 TCP 吞吐 `932~1233 Mbps`。经真实公网逐项定位并修复反模式 #26~#30 后的终态 1 Gbps 实测（每项 4 并发流）：

| 协议与场景（1G 真实公网） | 官方 `Xray 26.12.22` | `kerlico (io_uring)` | `kerlico (epoll)` | 关键公网收益 |
|---|---|---|---|---|
| **Vision innerTLS 下行** | `941.1M` / 代理 `14.25%` / 整机 `41.63%` / `37.5 MB` | **`949.2M` / 代理 `0.00%~0.13%` / 整机 `36.67%~40.5%` / `7.3 MB`**（`bpf=3`） | **`948.2M` / 代理 `0.00%` / 整机 `36.67%` / `7.0 MB`**（`bpf=3`） | **代理 CPU 归零，内存 `5.1×`，10 轮 40 流 0 报错** |
| **Vision innerTLS 上行** | `943.5M` / 代理 `15.62%` / 整机 `43.98%` / `37.1 MB` | **`985.4M` / 代理 `0.00%~0.13%` / 整机 `26.38%` / `7.4 MB`**（`bpf=3`） | **`984.5M` / 代理 `0.00%` / 整机 `26.88%` / `7.0 MB`**（`bpf=3`） | **整机 CPU 直降 `-17.6%`，内存 `5.0×`** |
| **Vision rawTCP 下行** | `946.9M` / 代理 `33.62%` / 整机 `63.75%` / `37.6 MB` | **`948.0M` / 代理 `16.62%` / 整机 `39.00%` / `9.8 MB`** | **`948.3M` / 代理 `16.62%` / 整机 `38.62%` / `7.9 MB`** | **代理 CPU `2.02×`，整机 CPU `-24.8%`，内存 `3.8×`** |
| **Vision rawTCP 上行** | `940.3M` / 代理 `25.13%` / 整机 `58.63%` / `36.7 MB` | **`972.7M` / 代理 `17.25%` / 整机 `45.88%` / `10.1 MB`** | **`955.8M` / 代理 `17.62%` / 整机 `45.49%` / `9.7 MB`** | **吞吐 `+32M`，代理 CPU `1.46×`，整机 `-12.8%`** |
| **XHTTP `stream-one` 下行** | `948.8M` / 代理 `61.94%` / 整机 `89.84%` / `39.4 MB` | **`949.7M` / 代理 `18.12%~20.0%` / 整机 `40.50%~44.0%` / `11.0 MB`** | — | **代理 CPU `3.1×~3.4×`，整机 CPU `2.0×~2.2×`，内存 `3.6×`** |
| **XHTTP `stream-one` 上行** | `910.8M` / 代理 `57.99%` / 整机 `99.07%` / `44.6 MB` | **`933.7M` / 代理 `15.22%` / 整机 `43.78%` / `22.6 MB`** | — | **代理 CPU `3.81×`，整机 `2.26×`，RSS 从 `54.5M` 压至 `22.6M`** |
| **Vision XUDP 上行** | `999.9M` / 代理 `99.59%` / 整机 `135.95%` / `43.2 MB` | **`1000.0M` / 代理 `60.11%` / 整机 `103.03%` / `8.2 MB`** | **`1000.0M` / 代理 `58.62%` / 整机 `102.00%` / `8.0 MB`** | **代理 CPU `1.66×~1.70×`，整机 `-33%`，内存 `5.3×`** |
| **Mieru TCP 下行** | — | **`939.1M` / 代理 `15.98%` / 整机 `36.59%` / `9.0 MB`** | `948.4M` / 代理 `17.63%` / 整机 `40.88%` / `8.2 MB` | **修后 `io_uring` 代理降 `-31%`、整机降 `-17.2%`，全面反超 `epoll`** |
| **Mieru TCP 上行** | — | **`953.9M` / 代理 `19.00%` / 整机 `42.00%` / `16.6 MB`** | `958.7M` / 代理 `18.24%` / 整机 `41.26%` / `21.9 MB` | **满线速 954 Mbps，低内存稳定运行** |
| **Mieru UDP 下行** | — | **`287.9~394.3M` / `11.9 MB`**（`RcvbufErrors` 降 `8×`） | `267.6M` / `14.6 MB`（`epoll_pwait2` 提速） | **公网默认 `rmem_max=212 KiB` 客户端丢包 `12% -> 1.5%`，吞吐 `+54%`** |
| **Mieru UDP 上行** | — | **`698.5~709.9M` / 代理 `47.8%` / `14.2 MB`** | `631.8~741.3M` / 代理 `43.4~45.8%` / `12.4 MB` | **修复 `fixed_files` 泄漏后提速 `+67 Mbps`** |

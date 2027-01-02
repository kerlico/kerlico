# Kerlico 数据面与协议优化指南

[English](../optimization.md) · [简体中文](optimization.md)

- [0. 性能目标与约束](#0-性能目标与约束)
- [1. 密码运算、融合汇编和多包 SIMD](#1-密码运算融合汇编和多包-simd)
- [2. 避免用户态载荷复制](#2-避免用户态载荷复制)
- [3. C++20 容器与编译器优化](#3-c20-容器与编译器优化)
- [4. 事件驱动转发和 CPU 亲和性](#4-事件驱动转发和-cpu-亲和性)
- [5. 保持报文兼容的传输控制](#5-保持报文兼容的传输控制)
- [6. 内核卸载、批处理与 Linux `io_uring`](#6-内核卸载批处理与-linux-io_uring)
- [7. 协议优化建议、常见问题与测量结果](#7-协议优化建议常见问题与测量结果)
- [7.2 常见问题](#72-常见问题)
- [7.6 本地协议测量](#76-本地协议测量)

`mieru` 基准测试（`v2.2.1` → `v2.3.0`）对比了 Kerlico 和上游官方实现。TCP 速率为 1 Gbps 时，上游的总 CPU 用量为 Kerlico 的 2.35–2.56 倍，用户态 CPU 用量为 3.90 倍。UDP 速率为 500 Mbit/s 时，上游的 CPU 用量为 Kerlico 的 3.84 倍。UDP 上行速率为 1 Gbps 时，仅 Kerlico 达到线速，单位 CPU 用量可提供的带宽为上游的 3.0–3.3 倍，内存占用为上游的 1/8.6。

> 优化任何协议（`vless`、`ss2022`、`anytls`、`hy2`、`wg`、`openvpn` 或 `socks5`）或共享热路径（`outbound`、`ipstack` 或 `dns`）前，须逐项核对本指南。新验证有效的技术、微架构优化或发现的底层误区须在同一次变更中补入本文。

---

## 0. 性能目标与约束

### 0.1 CPU 预算、报文兼容性和模块边界

1. 在带宽给定时尽量降低总 CPU 用量（`User + Sys`），或在单核或多核 CPU 预算固定时尽量提高吞吐量（Mbps 或 Mpps）。线程私有的预分配池和定长环形缓冲区可在限定范围内用内存换取吞吐量。结合按需分页和峰值过后的滞后收缩策略，稳态 RSS 须明显低于采用垃圾回收的上游实现。
2. 保持逐字节的协议兼容性。官方客户端（`mita`、`Xray`、`sing-box`、`Hysteria 2`、`shadowsocks-rust`、`WireGuard` 和 `OpenVPN`）及第三方落地节点必须能直接连接。优化仅限内部计算、内存布局和驻留方式、调度以及内核 I/O 接口。所有协议语义均须保留，包括 TCP 半关闭（`EOF`）后排空下行数据，以及仅在双向都空闲时回收连接。
3. 入站负责认证、解封装并提交 `Handoff`。仅 `sdk/kerlico/outbound` 负责拨号。事件循环接管 `target_fd` 前，`Outbound::dial_native` 须完成 FakeDNS 域名还原、流量嗅探、路由规则匹配、私网泄漏拦截、流量统计绑定和非阻塞 `connect`。日志、API 响应和错误信息中不得出现落地凭据。

### 0.2 分析每字节开销

满载采样时，macOS 使用 `/usr/bin/sample`，Linux 使用 `perf record` 和 `perf report`。安装了 GNU time 的系统可结合 `/usr/bin/time -v` 的输出比较 `User%` 和 `Sys%`。

```mermaid
flowchart TB
    K_IN["内核接收<br/>Sys: 系统调用 / so_lock / copyout"] --> U_PROC["用户态协议处理和密码运算<br/>User: AEAD / 哈希 / 容器 / 引用计数"]
    U_PROC --> U_COPY["用户态数据搬移（目标为零）<br/>User: memmove / 向量清零 / 环形缓冲区暂存"]
    U_COPY --> K_OUT["内核发送<br/>Sys: 系统调用 / GSO / io_uring / 零复制 DMA"]
```

选择优化方案前，先区分用户态计算、内存搬移和内核同步三类开销。

- 用户态计算包括 AEAD 加解密、密钥派生与哈希、混淆位运算、会话查找、容器分配、原子引用计数更新和隐式的缓冲区 `memset(0)`。
- 用户态内存搬移包括在 `recv` 缓冲区、临时解密块、`pipe_` 环形缓冲区、转发线程的 `io_buf` 及加密组装缓冲区之间反复调用 `memcpy` / `memmove`，以及由此产生的 L1D/L2 缓存污染。目标是消除这些复制。
- 内核与同步开销包括逐包调用 `sendto` / `recvfrom` / `read` / `write` 进入内核、多个线程争用同一套接字的 `so_lock`、每条流的两个线程通过 `condvar` / `futex` 跨核唤醒，以及 `epoll_ctl` 频繁插入和删除红黑树节点。

---

## 1. 密码运算、融合汇编和多包 SIMD

见 `protocols/mieru/src/mieru.hpp` 和 `protocols/mieru/src/mieru.cpp`。

### 1.1 子密钥派生与不变量缓存

有些协议使用长 nonce 的 AEAD，或根据每个包的盐值派生子密钥。`XChaCha20-Poly1305(K, N[0..24))` 可表示为下式。

$$K_{\text{sub}} = \operatorname{HChaCha20}(K,\, N[0..16)), \qquad C = \operatorname{ChaCha20-Poly1305}(K_{\text{sub}},\, 0^{32} \parallel N[16..24))$$

以下两种情形可在报文格式不变的前提下复用派生的子密钥。

- **TCP 流。** `StreamAead` 每次操作都对大端 nonce 执行 `+1`。低 64 位 `N[16..24)` 从 `0xFF -> 0x00` 回绕前，前 16 字节 `N[0..16)` 保持不变，每 $2^{64}$ 次递增回绕一次。`StreamAead` 缓存 $K_{\text{sub}}$ 和本机字节序的 `uint64_t nonce_lo64_`。在小端系统上通过 `bswap64` 写回大端值，仅在进位（`nonce_lo64_ == 0`）时重新计算 `HChaCha20`。长流因此省去超过 99.999% 的重复 `HChaCha20` 调用。
- **同一包内复用子密钥（`PacketSubkeyAead`）。** 同一 UDP 数据报的加密帧头（32 B 元数据）和加密载荷使用相同的 24 B nonce 或相同的 16 B 前缀时，每包只派生一次 $K_{\text{sub}}$，两段共用，子密钥派生开销降低 50%。

### 1.2 BoringSSL 融合汇编与分离的认证标签

- BoringSSL 通用的 `EVP_AEAD_CTX` 占 584 字节。每包临时执行 `init` 和 `cleanup` 都涉及函数指针表间接调用和通用 `CRYPTO_IOVEC` 分支检查。析构还会调用编译器无法消除的 `OPENSSL_cleanse`，通过 `volatile` 循环将栈上 584 B 清零。在高频小包路径上，封装开销可能超过加密本身。
- 直接调用 BoringSSL 内部的融合汇编入口 `chacha20_poly1305_seal` / `chacha20_poly1305_open`。入口按 CPU 特性分派，栈上只需构造 48 B / 64 B 的 `union chacha20_poly1305_{seal,open}_data` 参数块。每包 AEAD 上下文缩减为栈上 45 字节、可平凡析构的结构体。微基准测试中单核小包吞吐量提高 76%（`1.81 -> 3.19 Mpps`）。
- **分离标签的原地解密（`open_gather`）。** 若报文在密文和标签之前、之间或之后插入随机填充，使用分别接收 `ciphertext_ptr` 和 `tag_ptr` 的入口原地解密，省去先用 `memcpy` 拼接连续缓冲区的步骤。

### 1.3 短帧头的四路和八路 SIMD

- **BoringSSL 的单包 AVX2/NEON 汇编使用横向向量化。** 每次在同一包中并行计算 4–8 个 64 B 的 ChaCha20 块（合计 256–512 B），适合 1400 B 的载荷。代理协议还会处理 16–32 B 的定长加密头，例如 `mieru` 的 32 B 元数据、`ss2022` / AEAD 的加密长度头、控制包和独立 ACK。此时连一个 64 B 块都填不满，单包 SIMD 有 75%–87.5% 的通道闲置。
- **纵向转置（在寄存器中将 AoS $\to$ SoA）。** 将 4 个包（ARM64 NEON `uint32x4_t` / x86 SSE2 `__m128i`）或 8 个包（x86 AVX2 `__m256i`）的对应状态字 `state[0..15]` 纵向装入 16 个 SIMD 寄存器。`v[i]` 保存这 4 个或 8 个包的第 `i` 个 32 位状态字。
  1. **消除对角重排。** 横向单包 ChaCha20 每轮后都要沿对角线旋转通道（`pshufd` / `EXT`）。纵向布局让 16 个状态字各占一个寄存器，列轮和对角轮只需重排寄存器下标，无需跨通道重排指令。16 位和 8 位循环移位只需一次硬件字节重排（`REV32` / `TBL` 或 `_mm256_shuffle_epi8`），12 位和 7 位循环移位用移位和插入实现（NEON `USHR + SLI`）。
  2. **两个半块与展开的 128 位、基数为 $2^{44}$ 的 `Poly1305`。** `hchacha20_subkey_batch4/8` 和 `chacha20_poly1305_{seal,open}_meta32_batch4/8` 在同一批中生成 `counter=0` 的 Poly1305 一次性密钥和 `counter=1` 的 32 B 密钥流，配合基数为 $2^{44}$ 的 `Poly1305` MAC。三个块的计算完全展开，使用 `__uint128_t` 和硬件 `MUL + UMULH`。
  3. **按共享密钥指针跨端口分组（`WindowKeyEntry*`）。** 多端口客户端可向不同本地端口发送数据，各会话共享同一用户在同一时间窗内的主密钥。每批接收开始时，按 `const WindowKeyEntry*` 指针是否相等跨端口分组，再交给八路 AVX2 引擎，使不同端口的包交错到达时也能填满 8 个通道。
  4. **批尾掩码填充。** 剩余 `1..3` 个包时仍使用 SIMD。批次未满时，标量 C++ 处理尾包的实测 CPU 开销为 `6.0%`。用第 0 个包的副本填满空槽，执行一次四路 SIMD，仅写回前 `rem` 个槽位。
  5. **延迟批量加密出站控制包。** 接收循环触发的纯帧头响应（如独立 ACK）先进入 `reactor_tx_meta_` 待处理数组，批次结束时用八路或四路纵向 SIMD 统一加密并发送。

### 1.4 预计算哈希中间状态与寄存器中的密钥派生

- **前缀中间状态（`UserHintHasher`）。** 高频使用 SHA-256 计算 `StaticKeyPrefix || DynamicNonce`，且固定前缀包含一个或多个完整的 64 B 块时，构造时预先计算前 `N*64` 字节的 SHA-256 中间状态 `midstate_[8]`。预填最后一个 64 B 块的模板，依次放入固定余项、动态字段占位、`0x80` 结束字节和大端总位数。每包仅填入 16 B 动态 nonce 并调用一次 `SHA256_TransformBlocks(state, block, 1)`，按硬件特性使用 ARMv8 `SHA2` 或 x86 `SHA-NI` 指令。批处理接口 `apply_batch` 还将尾块模板复制移到逐包循环外。
- **预设密钥的 PBKDF2（`PreKeyedPbkdf2`）。** 密码固定时预先计算 HMAC 的 `ipad_state[8]` 和 `opad_state[8]`。64 轮 PBKDF2-HMAC-SHA256 只需 130 次单块 `SHA256_TransformBlocks` 调用，全程使用寄存器和栈，无需堆分配或 `EVP_MD_CTX`。

### 1.5 循环群轨道分解与位排列的并行前缀 SIMD

- **折叠轨道周期。** 对使用旋转掩码的位交织算法，恒等式 $\operatorname{rot}_{64}(H \parallel H, s) = \operatorname{rot}_{32}(H, s \bmod 32) \parallel \operatorname{rot}_{32}(H, s \bmod 32)$ 将轨道周期限制在 32 以内，启动时可预计算全部轨道掩码。
- **五级并行前缀 SIMD 与按 CPUID 启用的 BMI2。** 将 $O(\text{bits})$ 的逐位分支循环改为 *Hacker's Delight* 第 7-4 节中的五步无分支并行前缀压缩与扩展算法（sheep and goats），同时处理两条 64 位 NEON / SSE2 通道，吞吐量达到原来的 15.2 倍。在 x86_64 上，依据运行时 CPUID 启用单指令 `_pdep_u64` / `_pext_u64`，但须排除 AMD Family `<= 0x17`（Zen 1、Zen 2 及更早型号）。这些处理器用微码模拟 `PDEP` / `PEXT`，耗时 18–300 个周期，慢于 SSE2 并行前缀。

### 1.6 线程私有的 16 KiB SIMD ChaCha20 随机数池

随机填充和 nonce 若逐包调用 `RAND_bytes`，每次都要更新 DRBG 状态。使用 `thread_local` 的 16 KiB 随机数池，耗尽时通过一次 `CRYPTO_chacha_20`（AVX2/NEON）调用补充 16 KiB 密钥流。每消耗 256 KiB，调用 `RAND_bytes` 获取 32 B 新种子重新播种。随机字节生成开销降低超过 95%。

---

## 2. 避免用户态载荷复制

实现见 `protocols/mieru/src/tcp_read.cpp`、`protocols/mieru/src/tcp_write.cpp`、`sdk/kerlico/outbound/outbound.cpp`。

在直接转发路径上，从 `readv` / `recv` 读入到 `writev` / `sendmsg` 发出，载荷在用户空间的地址保持不变。原地加解密（`in == out`），避免使用 `memcpy` 或 `memmove` 搬移载荷。

### 2.1 TCP 下行的 `::readv`、帧头预留与原地加密

先用 `read(target_fd, io_buf)` 读取，再通过 `memcpy` 将明文复制到 `tx_buf` 以便组帧、加密和调用 `send`，会让每个包多一次完整复制。`recv_and_seal_tcp_downlink_direct` 和 `StreamAead::seal_frame_inplace` 通过以下步骤省去这次复制。

1. **预留随机间隔。** 在外层连接的 `tcp_tx_buf_` 内，预先为最多 4 个 16 KiB 分片随机选定前后缀填充长度，在每段前精确预留 `[nonce24?] + meta32 + tag16 + prefix_pad` 所需的字节。
2. **散布读取到最终位置。** 构造 `struct iovec iov[4]`，指向 4 处预留间隔之后的最终密文位置。调用一次 `::readv(target_fd, iov, 4)` 或使用 `io_uring` 的 `IORING_OP_READV`，内核的 `copyout` 直接将明文写入最终位置。
3. **趁数据仍在缓存中原地加密。** 对前面的完整段和最后可能短读的一段，原地填好帧头并执行 AEAD 加密（`in == out`）。数据刚从内核读入，仍留在 L1D，缓存命中率接近 100%。紧跟最后一个分片实际读到的字节写入 `tag16 + suffix_pad`，确保短读不会留下未初始化的空隙，再用一次 `::send` 发往客户端。

### 2.2 TCP 上行的 `iovec`、`::writev` 和 `MSG_DONTWAIT`

1. **收集原地解密的切片。** 在 256 KiB 的 `BufferedTcpInput`（`in.buf`）内逐帧原地解密。将指向 `in.buf` 的明文切片 `{plain_ptr, plain_len}` 放入栈内的 `struct iovec tcp_direct_iov_[32]`，省去向中间环形缓冲区 `pipe_` 的复制。物理相邻的切片通过扩展 `iov_len` 自动合并。
2. **用 `MSG_DONTWAIT` 追加尾部数据。** 若解析到 `in.buf` 末尾时遇到不完整的帧，且剩余容量满足 `cap - tail >= 16 KiB`，暂缓通过 `memmove` 将残帧移回缓冲区头部。立即调用非阻塞 `::recv(..., MSG_DONTWAIT)`，把内核套接字中等待的数据追加到 `[tail .. cap)`，继续解码并将结果并入同一批 `tcp_direct_iov_`。
3. **直接写出，按需回退。** 调用一次 `::writev(target_fd, tcp_direct_iov_, cnt)` 将 `in.buf` 中的切片直接写入 `target_fd`。仅当 `target_fd` 的内核发送缓冲区已满，返回 `EAGAIN` 或只写入部分数据时，才分配 `pipe_` 暂存剩余字节，并注册可写事件以异步排空。链路畅通时 `pipe_` 不分配内存，占用 0 字节。
4. **保证指针有效。** 通过 `memmove` 将 `in.buf` 中的残帧压紧到头部之前，以及调用可能覆盖已消费前缀的 `recv` 之前，必须先写出所有待处理的 `tcp_direct_iov_` 条目，避免悬空指针。实测分析中，`_platform_memmove` 从占样本总数的 `6.4%` 降至 `0` 个样本。

### 2.3 直接写入阻塞读者的缓冲区

有些下游通过 `read_app(user_buf, cap)` 同步读取，例如经远程代理协议串接的落地流，此时没有可接管的原生 `target_fd`。若 `pipe_` 为空，读取线程在 `rx_mu_` 保护下登记 `parked_dst_ = user_buf` 并休眠。生产线程收到并解密有序数据后，持锁直接写入 `parked_dst_`，随后唤醒读者，消除 `producer -> pipe_ -> consumer` 的两次复制。

### 2.4 通过 `RefWireSlabPool` 共享报文帧并重传

- **多方零复制共享。** 对保留重传窗口的协议（如 `mieru` UDP ARQ），使用按 64 B 对齐的 2 KiB `RefWireSlab` 内存块池。每块包含 `std::atomic<uint32_t> refs`，每个线程有 64 槽的无锁快速空闲列表，另有全局栈式缓冲池。下行加密将完整的报文密文直接写入 `RefWireSlab`。此后，`flights_` 重传窗口、96 B 异步发送槽、Linux GSO 聚合器和 `IORING_OP_SENDMSG_ZC` 的内核 DMA 页面固定表共用 `RefWireSlabHandle` 引用计数，无需第二份副本。每槽内嵌 16 KiB 缓冲区时占 `16.4 KiB/slot`，共享后降至 `96 B/slot`，缩小约 170 倍，整个队列可留在 L2。
- **丢包率 `< 0.1%` 时不要预先备份明文。** 重传或 MTU 变化可能需要使用新序列号或帧头重新封装。若在 `tx_mu_` 保护下对每个包用 `memcpy` 备份明文，发生率仅为 0.1% 的事件会使另外 99.9% 的包也承担双倍内存和复制开销。只保留加密的 `RefWireSlab`。实际发生丢包重传或 TLP 探测时，再用会话密钥原地解密该 `RefWireSlab` 并重新加密封装。

### 2.5 解封装后通过内核 `splice()` 透传字节流

TCP 握手帧移除后，如果用户态无需逐帧改写数据，例如 `socks5` TCP CONNECT，或 `vless` Vision 进入原始 TLS 透传状态 `kCommandDirect` 后，`InboundStream` 可提供底层 `fd`。Linux 上的 `sdk/kerlico/outbound/outbound.cpp` 使用 `splice()` 经 256 KiB 管道转发，字节保留在内核页缓存中，无需往返用户态。

### 2.6 内层代理帧的定长二进制键和预编码模板

内层 UDP 复用（`0x03`、`socks5` UDP、`XUDP`）时，避免每次查找都通过 `inet_ntop` 格式化 `"ip:port"` 形式的 `std::string`，也不要逐包向 `std::vector` 头部插入数据。使用预混合哈希值的 24 B 定长二进制 `UdpTargetKey` 作为扁平哈希表的键。建立关联时只编码一次二进制目标地址头模板（如 `cached_udp_hdr[22]`），后续数据包可通过两段 `iovec` 发送，或按固定偏移写入。

---

## 3. C++20 容器与编译器优化

实现见 `protocols/mieru/src/containers.hpp`、`protocols/mieru/src/session_types.hpp`、`protocols/mieru/src/mieru.cpp`。

### 3.1 `AlignedRawBuf` 和 `std::vector<uint8_t>` 字节缓冲区

C++ 标准要求 `std::vector<uint8_t>(N)` 和 `.resize(N)` 将新增元素值初始化为 `0`。即使随后的 `recv()` 或 AEAD 加密会覆盖所有字节，也可能先执行整段 `memset(0)`。默认分配器通常只提供 8/16 B 对齐。热路径字节缓冲区使用 `AlignedRawBuf`，底层通过 `::operator new[](cap, std::align_val_t{64})` 分配。

- **无需清零。** 分配和扩容时不写入新增字节。
- 按 64 B 缓存行对齐，满足 AVX2 的对齐要求。
- **支持按需分页。** 在预留的 256 KiB 连续地址范围内，只要未访问高地址页面，操作系统就无需为其分配物理页框，空闲连接也不会因此增加 RSS。

### 3.2 内联数组和 `SmallVec<T, InlineN>`

- 热路径上的局部动态集合，包括待重传列表、各批次的待处理会话列表、合并发送的链路列表和微聚合切片，均使用 `SmallVec<T, InlineN>`。底层是未初始化的字节存储 `alignas(T) unsigned char storage_[InlineN * sizeof(T)]`。稳态无需堆分配，未用槽位无需默认构造，对平凡类型调用 `clear()` 只需一次寄存器写入 `size_ = 0`。
- **逐包或逐批调用的函数不得用 `= {}` 初始化大型栈数组。** 在 Linux 6.12 真机上以 100–500 Mbit/s 的中小批次压测时，对 64 槽的 `msghdr[64]`、`sockaddr_storage[64]` 和 `iovec[64]`（合计约 `15.4 KiB`）使用 `= {}` 清零会消耗 4%–7% CPU。热路径上的大型栈数组应以未初始化形式声明，仅为实际使用的 `[0 .. active_cnt)` 元素赋值。`std::string` 和 `UserHintHasher` 等构造成本较高的对象也应移入 `[[unlikely]]` 的新握手慢路径，按需构造。

### 3.3 会话指针、`std::shared_ptr` 和代次检查

每次逐包查找都复制 `std::shared_ptr<Session>`，会在会话控制块上产生一对 `lock xadd` / `ldaddal` 原子读改写操作，多核和单核高包速率下开销都很明显。线程私有缓存 `ReactorRxCache` 以容器的变更代次计数器 `epoch` 校验有效性。只要 `epoch` 不变，会话表就保证仍持有强引用。热路径的查找、解码和分组全程传递原始指针 `Session*` / `const WindowKeyEntry*`。只有在本批次首次将该会话标记为待处理（每批至多一次），或把异步任务交给其他线程时，才获取 `shared_ptr`。

### 3.4 扁平哈希表、环形位图和 SIMD 过滤器

逐包处理的数据面路径不得使用 `std::map`、`std::set`、`std::unordered_map` 或 `std::list`。逐节点分配和指针追踪会破坏缓存局部性，应尽量使用连续存储。

| 场景 | 避免使用 | `containers.hpp` 中的替代方案 | 行为 |
|---|---|---|---|
| 键值查找或路由表 | `std::unordered_map` | `FlatHashMap` 和两级 `PeerContext` | 容量为 2 的幂，采用开放寻址和线性探测。删除标记占比高时原地压紧。单一源端口只有一个会话时，直接使用 `PeerContext::hot_session` 指针 |
| 线程私有的活跃会话缓存 | 直接映射的单槽数组 | `64 × 2` 组相联的 `ReactorRxCache` | 两路组相联和 MRU 交换可避免多端口客户端（8–16 个端口）因哈希桶的生日碰撞而反复替换缓存项 |
| 序列号重传窗口和重排序窗口 | `std::map<uint32_t, Pkt>` | `FlightRing` / `ReorderRing`（`SeqRing`） | 通过 2 的幂次容量对应的回绕掩码和 `uint64_t` 占用位图实现 $O(1)$ 寻址。单次 `__builtin_ctzll(~word)` 可在 $O(1)$ 时间内定位连续有序区间。按需从 64 $\to$ 4096 槽扩容 |
| 流式异步回退缓冲区 | `std::deque<uint8_t>` | `ContiguousByteRing` | 一段或两段连续内存即可零复制 `writev`。突发分配的 `> 256 KiB` 内存块排空后缩至 `32 KiB`。常规块采用空闲滞后收缩，并由 10 秒定时器调用 `trim_if_empty(0)`，避免峰值内存长期驻留 |
| 细粒度 RTO/TLP 定时器 | `std::priority_queue` 与延迟删除 | 四叉侵入式索引堆 `MicroTimerHeap` | 各会话记录 `heap_idx`，可在 $O(\log_4 N)$ 时间内原地更新或取消定时器，无需为节点分配堆内存 |
| 滑动窗口重放防护 | 全局加锁的 `std::unordered_set` 或双缓冲清空 | 64 分片、16 路的 `SimdReplayFilter` | 每个分片独占 64 B 缓存行以避免伪共享。每桶恰好 64 B，含 16 个单字节指纹标签，一条 SSE2/NEON 指令即可并行比较。桶满时淘汰最早的条目，避免整体清空产生的检测空窗 |

### 3.5 编译器代码生成

1. **别名。** C++（`[basic.lval]`）允许 `unsigned char*` 访问其他对象，包括类成员。在 `uint8_t*` 是该类型别名的平台上也适用。写入缓冲区可能迫使编译器重新加载成员或放弃向量化。仅当调用方保证满足无别名要求时，核心编解码、帧头读写和加密封装才可使用 `uint8_t* __restrict`。保留有意设计的原地操作。
2. **静态函数指针回调。** 热路径使用 `void (*fn)(void* ctx, ...) noexcept` 和 `void* ctx`，避免 `std::function` 的类型擦除成本，以及闭包超过 `std::function` 内联缓冲区时的堆分配。
3. **寄存器内转换字节序并避免除法采样。** 协议字段使用定长 `memcpy` 配合 `__builtin_bswap16/32/64`，可编译成单条寄存器指令 `REV` / `BSWAP`。当随机采样范围为 2 的幂时，优先使用掩码 `& (2^k - 1)`，避免 `%` 引发的 20–40 周期整数除法。
4. **按批读取时钟。** 每批 I/O 开始时仅调用一次 `steady_now_ns()`（`clock_gettime(CLOCK_MONOTONIC)`），同一批 64 个包共用时间戳。认证所需的分钟级墙上时钟时间缓存在 `thread_local` 中，每 50 ms 刷新。
5. **跨编译器的 `target("avx2")` 多版本函数。** 在标有 `__attribute__((target("avx2")))` 的函数内，调用 `__m256i` 内建函数的辅助逻辑不得写成 C++ lambda。GCC 14 和 Clang 19 都不会将外层的 `target("avx2")` 属性传递到 lambda 生成的 `operator()`，会导致内联错误。将辅助逻辑提取为独立的顶层 `static inline __attribute__((target("avx2"), always_inline))` 函数。

---

## 4. 事件驱动转发和 CPU 亲和性

实现见 `protocols/mieru/src/tcp_relay.cpp`、`protocols/mieru/src/udp_relay.cpp`、`sdk/kerlico/outbound/outbound.cpp`。

### 4.1 通过 `NativeRelayReactor` 转发原生 TCP 流量

- 阻塞式流接口通过 `poll()` 和 `condition_variable` 协调每条代理子流的两个转发线程，每个方向各一个。8 条并发流就会产生至少 16 个频繁抢占的线程和每秒数万次跨核 `futex` 唤醒。性能分析显示这部分消耗接近总 CPU 用量的一半。
- `Outbound::dial_native` 负责还原 FakeDNS 域名、嗅探流量、执行路由规则和私网检查、绑定统计并执行非阻塞 `connect`，随后调用 `InboundStream::try_adopt_native_tcp_fd(target_fd, stats)`。支持接管的协议将 `target_fd` 注册到进程内按需启动的 `NativeRelayReactor`（macOS 使用 `kqueue`，Linux 使用 `io_uring` 或 `epoll`，共 4–16 个分片）。`dial_native` 随即返回。接管后无需逐流创建转发线程或唤醒条件变量。多流满载时总 CPU 用量降低 29%–56%。

### 4.2 外层连接的分片亲和性和多流 `tcp_cork`

按外层连接（如 `MieruLink`）的指针哈希值，将同一连接上复用的所有子流固定到同一个 `NativeRelayShard` 事件循环线程。

- 同一连接的所有下行子流由一个线程串行加密和写出，`send_mutex_` 几乎没有跨核争用。
- 同一轮事件循环中多条子流同时可读时，自动为外层连接启用 `tcp_cork`。各条子流原地加密的帧依次排入同一个 `tcp_tx_buf_`，该轮结束时通过一次 `::send` 统一交给内核。

### 4.3 `alignas(64)` 缓存行对齐与加锁顺序

- 会话接收锁 `rx_mu_` 和发送锁 `tx_mu_` 必须分别用 `alignas(64)` 对齐，各自独占缓存行，避免双向满载时 MESI 协议因伪共享反复转移缓存行。
- 另一方向频繁读取的字段放在独立缓存行上，通过 `acquire/release` 原子操作无锁同步，例如捎带 ACK 时读取的 `atomic_next_recv_` 和发送检查读取的 `atomic_adv_win_`。严禁嵌套持有 `rx_mu_` 和 `tx_mu_`。
- 如果批量异步提交（如跨会话的 `io_uring` `IORING_OP_WRITEV`）需要持续持有多个会话的 `rx_mu_` 直至 `io_uring_enter` 返回，须先用 `std::less<Session*>` 按全局地址顺序严格排序 `Session*` 列表并去重，再按此顺序加锁，避免循环等待。

### 4.4 TCP 与异步 UDP 的请求合并（flat combining）

多个线程在同一套接字上并发调用 `send` / `sendto` 会争用内核的 `so_lock`。在 macOS 上，8 个线程并发发送 1 Gbps UDP 时，`Sys CPU` 达到 `177%`。合并请求后，每批只有一个线程拥有套接字发送权。

- `try_lock` 未能获得发送权时，线程将轻量发送请求放入合并队列，不能先阻塞等锁再自行发起系统调用。TCP 借用调用方的栈缓冲区并复用 `thread_local` 条件变量。UDP 提交一个 96 B 的 `RefWireSlabHandle` 槽位后立即返回，无需阻塞。
- 持有发送权的合并线程循环排空队列，利用本核 L2 中的热数据，通过 `writev`、`UDP_SEGMENT` GSO、`sendmmsg` 或 `io_uring` 将请求批量提交给内核。1 Gbps UDP 测试中，`Sys CPU` 从 `177%` 降到 `45%`，吞吐量达到原来的 3.29 倍。

### 4.5 三时间窗无锁用户快照与 1024 槽源 IP 亲和性预测

- 用户目录由不可变快照 `UserDirectory` 表示，通过原子指针替换。预先派生三个时间窗 `(W-120s, W, W+120s)` 的密钥。gRPC 的 `Users/Add` 和 `Users/Remove` 可在运行中增删用户，数据面无需获取读写锁。
- 多用户节点使用含 1024 个槽位的无锁原子亲和性预测表，每项为 64 位的 `(ip_tag32 << 32) | user_idx32`。新会话或新端口的首个包优先尝试同一客户端源 IP 上次认证成功的用户槽位。对于并发连接较多的客户端，首次命中时握手查找复杂度从 $O(U)$ 降至 $O(1)$。

### 4.6 1 MiB 栈的工作线程池和析构顺序

使用有并发上限、可复用的 `SessionWorkerPool`，池中的 `CompactThread` 使用 1 MiB 栈。逐连接创建并分离的线程（`std::thread(...).detach()`）无法等待其退出。关闭组件时必须遵守以下顺序。

1. 设置 `stopping`，对监听描述符调用 `::shutdown(SHUT_RDWR)`，唤醒所有阻塞操作。
2. 对接收连接的线程和所有工作线程调用 `join()`，随后才能调用 `::close(listen_fd)`。
3. 每个线程退出时立即关闭其专用的 `io_uring` 描述符，释放内核中尚未完成的操作持有的引用。
4. 最后销毁零复制页面固定表、`RefWireSlabPool` 和会话对象。

### 4.7 利用空闲核心并行处理 AEAD 批次（`sdk/kerlico/core/parallel_crypto.hpp`）

单线程事件循环中，内核 TCP 收发速率 $B_{\text{tcp}}$ 和单核 AEAD 速率 $B_{\text{aead}}$ 共同限制单条加密流的吞吐量。

$$B_{\text{single}} \approx \frac{1}{\frac{1}{B_{\text{tcp}}} + \frac{1}{B_{\text{aead}}}}$$

单核原始 TCP 达到 `~60 Gbps`、单核 TLS 1.3 / ChaCha20-Poly1305 达到 `~31 Gbps` 时，串行处理的上限为 `~20.5 Gbps`。借鉴 ZIO 的 auto-fork 机制，`ParallelCryptoPool::try_parallel_for` 利用空闲核心，同时避免空载时占用 CPU 和满载时调度过多线程。

1. 一次操作为整批预留序列号或 nonce。多个核心可同时处理同一条流中互不重叠的区域，无需共享 AEAD 锁。
   - **TLS 1.3（VLESS REALITY / Vision `kCommandEnd` / XHTTP）。** BoringSSL 的 `const EVP_AEAD_CTX` 在 `EVP_AEAD_CTX_init` 后只读。`RecordCipher::claim_{write,read}_sequences(N)` 一次预留连续区间 `[base_seq, base_seq + N)`。多个核心随后可在同一缓冲区内无锁并行执行 `seal_inplace_at_seq` / `seal_two_into_at_seq` / `open_inplace_at_seq`。适用场景包括下行 `8 × 16 KiB` 的 `::readv`、延迟合并 `PBUF_RING` 批次，以及在上行 `wbuf` 内原地解密 `16` 条记录。
   - **隐式递增 nonce（Mieru TCP `StreamAead`）。** 低位计数器最多递增 $2^{64}$ 次即回绕。回绕前，每次操作都使用缓存的 `HChaCha20` `subkey` 和 `nonce_lo64 + k`。分片数量 `>= 4` 时，发送端先用八路或四路纵向转置 SIMD 一次加密全部 32 B 元数据头（`seal_meta32_stream_batch`，含 x86_64 SSE2 四路转置的 `hchacha20_sse2_x4`），随后通过 `try_reserve_parallel_nonces` 将载荷分段交给多个核心，原地执行 `seal_reserved_inplace`。接收端的 `tcp_reader_loop()` 先用约 350 ns 依次解析最多 16 个连续的 48 B 加密头，确定各帧的准确边界和隐式 nonce。随后多个核心在 `in.buf` 内并行调用 `open_reserved_to`，原地解密最多 `16 × 32 KiB` 的 ChaCha20-Poly1305 载荷，最后通过一次 `::writev` 写出各段。
2. 满载时由调用线程直接执行，空闲时让辅助线程休眠。
   - Linux 上 `effective_cpu_count()` 通过 `sched_getaffinity` 读取容器及 cgroup 的 CPU 亲和性限制。线程池按需启动栈大小为 1 MiB 的 `CompactThread` 辅助线程，数量上限为 `kMaxHelpers = 8`，每次调用最多使用两个。`VlessRelayReactor` 和 `NativeRelayReactor` 可按需扩展到 `4..16` 个分片。Linux 上启用 `SO_REUSEPORT` 的 UDP 使用 `1..8` 个分片。
   - 多条连接占满所有核心时，`idle_count_.load(relaxed) == 0` 使调用在 1 ns 内无锁回退到调用线程串行执行，避免队列积压和过多上下文切换。两次突发之间，辅助线程通过 `yield` / `pause` 自旋约 100 µs，使唤醒延迟保持在约 25 ns，随后在条件变量上休眠，空载 CPU 用量为 0.00%。为应对 cgroup CPU 配额限流，调用线程也会在短暂自旋后转入条件变量等待。
   - 本地 256 MiB 回环测试中，原始 TCP 达到 `59.44 Gbps`。`REALITY + VLESS, empty flow` 达到 `29.60 Gbps`（`MaxRSS 6.11 MB`）。`REALITY + VLESS Vision, plain payload` 从内存压力下的 `6.87 Gbps` 提升至 `33.60 Gbps`（`MaxRSS 7.81 MB`，`4.89×`）。单流 `Mieru TCP` 达到 `17.13 Gbps`。

### 4.8 合并转发通知并避免丢失唤醒

用独立标志抑制对非阻塞唤醒管道的重复写入，可能丢失通知。若 VLESS 转发分片在排空管道前清除标志，生产者可能在排空期间重新设置标志并写入。读取线程可能一次读走两个字节并处理队列中的任务，结果管道已空，标志仍置位。随后提交的资源所有者关闭任务会跳过通知，导致关闭流程一直等待回调。

根据队列是否从空变为非空决定是否发出通知。生产者持有队列互斥锁，在追加条目前检查会话队列和任务队列是否都为空。每批的第一个生产者写入一个唤醒字节。工作线程排空管道后，在同一把互斥锁保护下交换两个队列，再到锁外处理这一批。排空管道期间提交的任务加入当前批次。交换后提交的任务开启新批次并再次发送信号。[转发回归测试](https://github.com/kerlico/vless/blob/eecf9c819a250a5fd863c7bdc8fd064afe624f85/tests/vless_relay_wake.cpp)强制在排空期间提交任务，验证随后独立提交的任务也能执行。

在 macOS arm64 上使用 VLESS `26fedc8` 时，一次本地 `vless_e2e` 运行在 180 秒后超时。两次采样均显示主线程在 `close_owner_sync` 中等待，全部十个转发工作线程停在 `kevent`。[macOS CI 作业](https://github.com/kerlico/kerlico/actions/runs/51727018376/job/159913075475)也在该测试期间停止。日志中没有可用于定位停滞位置的堆栈跟踪。

## 5. 保持报文兼容的传输控制

实现见 `protocols/mieru/src/bbr.hpp`、`protocols/mieru/src/session_write.cpp`、`protocols/mieru/src/session_read.cpp`。

Mieru UDP、Hysteria 2 QUIC 和用户态协议栈 `libkerlico-ipstack` 都在 UDP 或其他不可靠承载上提供可靠传输。必须保留序号、确认号和窗口在协议中的语义。在协议允许的范围内，服务端可独立调整拥塞控制、丢包检测和 ACK 调度。Mieru 使用以下策略。

1. **用定点 BBRv3 限制读取量。** 控制循环使用 64 位定点运算。三槽 Kathleen Nichols `WindowedMaxFilter` 跟踪峰值带宽，控制器单独跟踪 `min_rtt`，两者均在常数时间内更新。`extra_acked` 补偿无线链路或 GRO 导致的 ACK 聚合。单轮丢包率超过 2% 时，`inflight_hi` 限制浅缓冲区承受的压力。读取 `target_fd` 前，`query_downlink_budget_bytes` 同时检查 `min(peer_wnd, bbr_cwnd) - inflight` 和可用的发送节奏令牌。只读取预算允许的字节。其余数据留在内核 `SO_RCVBUF` 中，TCP 接收窗口向源站施加背压，无需在用户态积压数据或让线程通过 `futex` 休眠。
2. **单次探测尾部丢包（RFC 8985 RACK-TLP）。** 一次突发传输的最后一两个包丢失时，可能没有后续包触发重复 ACK。令 `R` 为平滑 RTT（SRTT），缺失时取最小 RTT。只有一个包在途时，`tlp_pto_us` 使用 `max(1.5 × R, R + 2 × RTTVAR + 2 ms)`，否则使用 `1.5 × R + 1 ms`。两者均限制在 12–200 ms。若探测计时器早于重传超时到期，仅重传一次尚未确认且序号最高的包，不缩小 BBR 拥塞窗口。已有弱网 P99 对比采用 15 ms 下限，测得恢复时间约为 1.5 RTT（30–60 ms），对照组的 RTO 为 200–350 ms。
3. **减少独立 ACK（RFC 9000 §13.2.1）。** 批处理路径在前 64 个包中每两个包确认一次，此后每连续收到 16 个有序包或经过 1.5 ms 确认一次，遇到序号缺口立即确认。反向数据携带最新的 `unack_sequence` 并取消待发 ACK。实测反向控制流量减少超过 75%。事件循环用栈上的私有 `SmallVec` 保存延迟 ACK，省去互斥锁和定时器堆操作。原子快照 `next_timer_top_ns_` 让没有到期定时器的批次（实测负载中占 99%）无需锁定 `sessions_mutex_`。

---

## 6. 内核卸载、批处理与 Linux `io_uring`

实现见 `protocols/mieru/src/uring.hpp`、`protocols/mieru/src/udp_read.cpp`、`protocols/mieru/src/udp_write.cpp`、`sdk/kerlico/core/socket_tune.hpp`、`sdk/kerlico/app/main.cpp`。

### 6.1 用等长填充配合 `UDP_SEGMENT` 和 `UDP_GRO`

Linux `UDP_SEGMENT` 要求一批中前 `N - 1` 段的报文长度都等于 `gso_size`。对需要随机前后缀填充的满长包，从 1–8 均匀抽取 `prefix_len`，再设 `suffix_len = C - prefix_len`（例如 `C = 12`）。密文起始偏移随包变化，总长度保持不变。

一次 `sendmsg(UDP_SEGMENT)` 可提交 44 个包（61 KiB），由内核 GSO 或支持卸载的网卡分段。UDP 下行 1 Gbit/s 时，调用次数从每秒 97,000 次降至约 2,200 次。遇到 `EINVAL` 或 `ENOPROTOOPT` 时，原子切换到 `sendmmsg`。接收端通过 `UDP_GRO` 每次可读取 64 KiB，按 `gro_stride` 切分视图并直接交给八路 AVX2 解密。

### 6.2 自适应聚合上限为 1.0 ms 或 64 KiB

相邻接收批次间隔不超过 600 μs 时，视为活跃流。DNS、SSH 和网页首批请求等稀疏流量立即发送，人为等待时间为 0 μs。只有持续传输时才用 `::writev` 聚合，达到 1.0 ms 或 64 KiB 中的任一上限就写出。使用微秒级 `kqueue` 定时器或 Linux `ppoll` 的 `timespec`，避免 `poll()` 只能按整数毫秒等待的限制。

### 6.3 排空突发数据并分配 UDP 流量

- 当 `recvmmsg(..., 64)` 填满全部 64 个槽时，再允许 4–8 轮非阻塞读取，然后才返回 `epoll_wait` 或 `kevent`。事件循环更新自身定时器时无需写入 `wake_pipe_`。
- 仅在 `#ifdef __linux__` 下启用 `SO_REUSEPORT` 对 UDP 套接字分片。Linux 按四元组哈希分配数据报。macOS/BSD 路径可能将全部包交给最后绑定的套接字。

### 6.4 Linux `io_uring` 与就绪通知回退

`uring.hpp` 直接使用 `<linux/io_uring.h>` 和 `io_uring_setup`、`io_uring_enter`、`io_uring_register` 三个系统调用，无需 `liburing`。在 Linux 6.1 及以上版本，单线程持有的环首先请求 `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`。把待处理任务推迟到所属线程调用 `io_uring_enter(GETEVENTS)` 时执行，可减少跨核中断和缓存行传递。Proactor 使用 `IORING_REGISTER_PBUF_RING`、支持 `UDP_GRO` 的多次触发 `IORING_OP_RECV` / `IORING_OP_RECVMSG`，以及异步批量 `IORING_OP_SENDMSG` / `IORING_OP_WRITEV`。有长时间多次触发请求的环须使用原始描述符（第 7.2 节第 65 项）。旧内核（包括 6.0 以前的版本）可按可用功能依次回退到 `POLL_ADD_MULTI`、`POLL_ADD` 和 `epoll`。若 `seccomp` 拒绝调用（`ENOSYS` / `EPERM`）或设置了 `KERLICO_NO_URING=1`，则使用不依赖环的回退路径。

下列规则适用于在 Linux 6.12 硬件上集成和测试的实现。

1. **在工作线程创建单提交者环。** Linux 6.0 及以上版本会把 `ctx->submitter_task` 绑定到使用 `IORING_SETUP_SINGLE_ISSUER` 调用 `io_uring_setup()` 的线程。`DEFER_TASKRUN` 也要求 `SINGLE_ISSUER`。其他线程进入该环会收到 `-EEXIST`。在工作线程入口调用 `uring_.init(..., /*single_issuer=*/true)`，在 `th.join()` 后关闭环。由多个线程在互斥锁下轮流提交的环（包括异步发送合并器）须传入 `single_issuer = false`，只启用 `COOP_TASKRUN`。
2. **按单核 L2 容量分配接收缓冲区，并保留帧边界。**
   - 对 `target_fd` 下行等明文流，服务端可选择分片长度。使用 `32 × 16384 B` 载荷区（512 KiB，视布局预留 64 B/128 B 帧空间后约 516 KiB）和 `IORING_OP_RECV | IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST`。直接在最终偏移处接收，原地加密，每批通过一次异步 `IORING_OP_SENDMSG` 提交 1–8 个 `iovec`，省去独立的 `::recv`、`::send` 和载荷 `memcpy` 调用。完成后回收对应 `bid`。不得写入 `bufs[0].resv`，它与 `ring->tail` 在第 14–15 字节重叠。先关闭 `ring_fd`，再调用 `munmap`。
   - 对 Mieru UDP 上行等自带边界的数据报，使用 `IORING_OP_RECVMSG | IORING_RECV_MULTISHOT` 和 64 KiB 预供缓冲区。从 `io_uring_recvmsg_out` 直接解析 `PeerKey` 和 `UDP_GRO` 辅助数据。用该路径替换 `::ppoll()` 和 `::recvmmsg()`，通过 `while (cqe_ready())` 排空完成队列后，1 Gbit/s UDP 上行 CPU 从 50.26–64.98% 降至 39.03–43.52%（基线与当前值之比为 1.29–1.49）。
   - 对 `client_fd` 上每条 16,406 B 的 TLS 1.3 上行记录等分帧 TCP 流，固定步长每次偏移 `16448 mod 16406 = 42` 字节。重组和后续复制影响了 99.75% 的包，用户态 CPU 额外增加 2.5–3.5%。应直接接收到 128 KiB 的 `wbuf`，原地解密后用 `writev` 分散写出。
3. **在 Linux 6.12 上直接调用非阻塞 splice。** `io_splice()` 对 `IO_URING_F_NONBLOCK` 不支持 `io_poll`，因此 `IORING_OP_SPLICE` 会转交 `io-wq` 工作线程（`iou-wrk`）。在 500 Mbit/s Vision `innerTLS` 下行中，系统态 CPU 时间从 4.5 s 增至 15.93 s（原测试报告为 3.4 倍）。短传输还会设置 `REQ_F_FAIL` 并取消 `IOSQE_IO_LINK` 软链接。应使用 `POLL_ADD_MULTI` 并直接执行 256 KiB 的 `::splice()`。
4. **分开持久读监听和单次写监听。** 读监听（包括 `wake_pipe_[0]`）使用 `IORING_POLL_ADD_MULTI`。收到不带 `IORING_CQE_F_MORE` 的完成事件时重新注册，遇到 `-EINVAL` 时原子回退。单次 `POLLOUT` 在触发排空后自动解除，读监听保持不变。有界读取耗尽本轮额度时，通过 `carry_reads` / `requeue_read` 安排后续读取，并与当前 `on_cqe` 批次去重。
5. **每批只发布一次环位置。** 用 `for_each_cqe(...)` 处理当前 `[head, tail)`，再一次性发布 `cq_head` 和 `pbuf_ring->tail`。避免逐个完成事件调用 `__atomic_store_n(cq_head, ..., RELEASE)`。每流读取缓冲区不得小于 `epoll` 路径的容量（TCP 64 KiB、UDP 128 KiB）。
6. **监听唤醒管道就绪事件。** 一些 Linux 5.x 内核中，对空的 `O_NONBLOCK` 管道执行 `IORING_OP_READ` 会反复立即返回 `-EAGAIN`。应配合 `IORING_POLL_ADD_MULTI` 使用 `IORING_OP_POLL_ADD(wake_fd, POLLIN)`，就绪后非阻塞地排空。
7. **零拷贝内存页须保留至通知到达。** `IORING_OP_SENDMSG_ZC` 的首个 CQE 带有 `IORING_CQE_F_MORE` 时，网卡可能仍在通过 DMA 读取内存页。将 `RefWireSlabHandle` 保存在 `UringZcSlabTable` 中，收到 `IORING_CQE_F_NOTIF` 前不得释放或覆写缓冲区。仅对至少 16 KiB 的缓冲区或 GSO 大数据报启用此路径。
8. **达到实测阈值后才批处理。** 单个会话或 1–3 条就绪流直接调用 `::readv`、`::recv`、`::writev` 或 `::sendto`，配合承载连接的 `tcp_cork` 合并写入。轮询回退模式下，至少四条就绪流共享承载连接时才批量使用 `IORING_OP_READV` / `IORING_OP_RECV`。上行批处理条件为 `ucnt >= 2 && total_sqes >= 4`，非 GSO 下行为 `pcnt >= 12`。
9. **保持 `IORING_SETUP_SQPOLL` 关闭。** 省去 `io_uring_enter` 的代价可能是轮询线程独占一整颗核心（100% CPU），不符合固定带宽下的 CPU 预算。
10. **在 macOS 上编译检查 Linux 分支。** `PosixSimUringBackend` 可在各平台测试 `F_MORE` / `F_NOTIF` 两阶段引用和多次触发的 `POLL_ADD_MULTI`。用 Zig 交叉编译 Linux 目标，要求 `#ifdef __linux__` 路径零警告。

### 6.5 进程内存与 TCP 套接字默认设置

- 在 Linux 上，`sdk/kerlico/app/main.cpp` 请求 `prctl(PR_SET_THP_DISABLE, 1)`，防止 `khugepaged` 把稀疏映射合并为 2 MiB 透明大页。使用 glibc 时，启动时调用 `mallopt(M_ARENA_MAX, 4)`、`mallopt(M_TRIM_THRESHOLD, 256 * 1024)` 和 `mallopt(M_MMAP_THRESHOLD, 512 * 1024)`，此后约每 30 s 调用 `malloc_trim(0)`。这样可在数量有限的分配区内复用 64–256 KiB 内存块，同时让至少 512 KiB 的突发映射缓冲区在 `munmap` 时归还操作系统。将 mmap 阈值设为 64 KiB 时，连接频繁增减会反复触发 `mmap`/`munmap` 和跨核 TLB 失效。
- `sdk/kerlico/core/socket_tune.hpp` 请求 `TCP_NODELAY`、保活（空闲 45 s、间隔 15 s、探测四次）、在 `tcp_bbr` 可用时启用 `TCP_CONGESTION=bbr`，并通过 `TCP_NOTSENT_LOWAT=128 KiB` 限制待发数据。逐套接字设置不会更改主机 `sysctl`。

### 6.6 Linux eBPF `SOCKHASH` 转发

一对一裸 TCP 转发（包括 VLESS XTLS-Vision 的裸套接字 `kCommandDirect` 模式）可以省去 `::splice()` 每次传输所需的用户态唤醒、管道和两次系统调用。`protocols/vless/src/sockmap.hpp` 内嵌 20 条 `struct bpf_insn` 指令，通过 `syscall(__NR_bpf, ...)` 加载 `BPF_MAP_TYPE_SOCKHASH` 和 `BPF_PROG_TYPE_SK_SKB`（`BPF_SK_SKB_STREAM_VERDICT`），无需 `libbpf` 或运行时编译。

两个方向都使用内核唯一的 64 位 `SO_COOKIE`。映射表保存 `sockhash[cookie(c)] = t` 和 `sockhash[cookie(t)] = c`。`bpf_get_socket_cookie(skb)` 和 `bpf_sk_redirect_hash` 将 `sk_buff` 交给对端发送队列。即使查找未命中也必须返回 `SK_PASS`。在两次 `bpf_map_update_elem` 调用之间约 3 μs 的间隙里，返回 `SK_DROP` 可能丢弃 TCP 字节并引发内层 TLS `RECORD_LAYER_FAILURE`。配套的 `BPF_MAP_TYPE_HASH` 通过 `BPF_STX | BPF_XADD` 原子统计字节数。每 1 s 更新 `TrafficCounters` 并检查空闲状态。

1. 等待两个方向均进入 `kCommandDirect`、发送队列空闲且 `active_recv_gen == 0`。多次触发的 `IORING_OP_RECV` 以 `-ECANCELED` 完成后，非阻塞地排空残余数据。
2. 挂接前检查两端接收队列。若 `ioctl(fd, FIONREAD)` 报告有字节或 `poll(fd, POLLIN, 0)` 报告就绪，暂缓挂接。挂接后 `tcp_bpf_ioctl` 只能看到 `ingress_msg`，应依靠 `poll(POLLIN)` 检查待收数据。
3. 将两个描述符设为 `kEvCloseOnly`（`POLLRDHUP | POLLHUP | POLLERR`）。不监听 `POLLIN`，正常转发时便无需唤醒用户态或执行系统调用。
4. 在 `sockmap_active_` 期间，`on_fd_event` 仅可在 `(events & kEvErr) != 0` 时解除挂接。忽略当前 `epoll_wait` 或 `ready_polls` 批次中残留的 `kEvRead`/`kEvWrite` 事件。
5. 挂接至少 1 s 后，如果定时检查发现字节计数未增加且有输入待处理，回退到 `::splice()`。缺少 `CAP_BPF`/`CAP_NET_ADMIN` 或设置了 `KERLICO_NO_SOCKMAP=1` 时也使用 `::splice()`。

加密或复用的 Mieru 流没有可用于 `SOCKHASH` 的一对一裸 TCP 阶段，也不使用 `kTLS` 所需的标准 TLS 分帧。在缺少 `tls-hw-tx-offload` 的云主机上，软件 `kTLS`（`tls_sw`）比用户态 BoringSSL AVX2 多用 12–43% CPU（第 23 项）。在这类环境中，加密流应继续使用 BoringSSL Proactor 路径。

---

## 7. 协议优化建议、常见问题与测量结果

### 7.1 按协议选择优化方法

分层协议应从共享承载或复用层入手。一体化协议应检查整个缓冲和批处理路径。下表包含尚待评估的建议，macOS 实测结果见[第 7.6 节](#76-本地协议测量)。

| 模块或协议 | 建议检查的技术 |
|---|---|
| `vless`（REALITY / `mlkem768x25519plus` / Vision / XHTTP / XUDP） | 见第 4.7 和 7.4–7.6 节。复用 `sdk/kerlico/core/fast_containers.hpp`、`kerlico-blake3`（`sdk/third_party/blake3`）和 `ParallelCryptoPool`（`sdk/kerlico/core/parallel_crypto.hpp`）。TLS 1.3 和 VLESS Encryption（`src/vless_enc.{hpp,cpp}`）通过内联 `EVP_AEAD_CTX` 和批量预留序号，无锁并行执行 `seal_inplace_at_seq`、`seal_two_into_at_seq` 和 `open_inplace_at_seq`。中继密钥、BLAKE3 缓存、票据及直连模式见第 66–67 项。`VlessRelayReactor` 自适应使用 4–16 个分片，背压阈值为 256 KiB/64 KiB。Vision 采用零分配的 `seal_write_into`，按 8,171 B 分块执行 `filter_tls`，尽快进入 `kCommandEnd` 并释放 `VisionCodec` 和握手缓冲区。XHTTP 使用 16,375 B 的 DATA 载荷、1.5 MiB 的 H2 接收窗口（违规发送 `GOAWAY(FLOW_CONTROL_ERROR)`）、2 MiB/8 MiB 的 `PacketUp` 限制和 `DirectDataSink`。CommandMux/XUDP 使用零拷贝 `MuxFrameView`、缓存的二进制头部、无需逐流线程的 `try_adopt_native_{tcp,udp}_fd`，以及可无锁查询的不可变 `UserSnapshot`。 |
| `ss2022 / ss` | 使用 `AlignedRawBuf` 和 `::readv`，在加密长度与标签预留区之后接收下行数据，原地执行 AEAD，省去临时 `EVP_AEAD_CTX` 初始化。高包速率下评估 SIP022 UDP 头部的 4/8 路跨包转置 SIMD、Linux `UDP_GRO`、`recvmmsg`、多轮排空和 64 分片 `SimdReplayFilter`。 |
| `anytls / shadow-tls` | 评估由 `NativeRelayReactor` 接管 AnyTLS 子流、会话分片亲和性、用 `::readv` 向预留 7 B 帧头的槽读入数据，以及通过会话级 `tcp_cork` 让每次写出只产生一条 TLS 记录。考虑用 `FlatHashMap`、`SmallVec` 和无锁裸指针缓存减少逐帧 `shared_ptr` 原子操作及 `std::vector` 清零。 |
| `hy2` | 检查 `lsquic` UDP I/O 对 `UDP_SEGMENT` / `UDP_GRO` 和批量 `io_uring` `SENDMSG` 的适用性。在 `AlignedRawBuf` / `RefWireSlab` 临时存储中使用 64 位或 SIMD Salamander 异或，保留 QUIC 待发包（第 55 项）。评估采用二进制键 `FlatHashMap` 管理会话，并由 `NativeRelayReactor` 接管 TCP。 |
| `wg / openvpn` + `libkerlico-ipstack` | 考虑使用 `RefWireSlabPool` / `AlignedRawBuf`，为 WG/OpenVPN 头尾预留空间，使 `ipstack` 在最终密文偏移处输出数据，供融合 AEAD 原地处理。评估带代数检查的无锁裸指针缓存，用于 WG `counter` 重放窗口和对端查找。同时评估 Linux `UDP_GRO` / `io_uring` 批处理，以及 TCP 发送端的 64 位定点 BBRv3、RACK-TLP 和四叉 `MicroTimerHeap`。 |
| `socks5` / `outbound` / `dns` | 在 macOS 或其他不使用 `splice` 的路径上考虑通过 `NativeRelayReactor` / `AlignedRawBuf` 分散转发。为 UDP ASSOCIATE 评估 `recvmmsg`/`sendmmsg` 和 24 B 二进制目标键。DNS 缓存查询和并发上游请求使用固定大小的栈缓冲区与 `FlatHashMap`，避免热路径堆分配。 |

### 7.2 常见问题

1. **只初始化使用中的槽。** 在 100 Mbit/s 至 1 Gbit/s 的热路径上，`std::vector<uint8_t>(N)` 和用 `= {}` 初始化的大型栈数组可能让隐式 `memset(0)` 占用 4–10% CPU。使用 `AlignedRawBuf` 或未初始化的栈数组，读取前填好所需槽位。
2. **跨包批处理短头部。** 对单个 16–32 B 加密头部执行横向 SIMD 可能浪费超过 75% 的通道。包速率较高时，将四个或八个包转置处理，跨端口聚合同一密钥的任务，尾部剩余 1–3 个包用掩码处理。
3. **使用 BMI2 前检查 CPU 家族。** `_pdep_u64`/`_pext_u64` 的 CPUID 分派须排除 AMD Family `<= 0x17`，其中 Zen 1 和 Zen 2 使用较慢的微码实现。
4. **显式指定 AVX2 目标函数。** GCC 和 Clang 都不会把 `__attribute__((target("avx2")))` 传给嵌套 lambda 的 `operator()`。使用带 `target("avx2")` 的顶层 `always_inline` 函数。
5. **在同一工作线程初始化并提交环请求。** 启用 `IORING_SETUP_SINGLE_ISSUER` 时，必须由调用 `io_uring_setup` 的线程调用 `io_uring_enter`，否则 Linux 6.0 及以上版本返回 `-EEXIST`。多个提交者通过互斥锁共享的环应禁用 `SINGLE_ISSUER`。
6. **监听非阻塞管道就绪事件。** 在 Linux 5.x 上，对 `O_NONBLOCK` 管道执行 `IORING_OP_READ` 可能反复返回 `-EAGAIN`。使用 `IORING_OP_POLL_ADD(POLLIN)`。
7. **保留零拷贝发送缓冲区。** `IORING_OP_SENDMSG_ZC` 的首个 CQE 带有 `F_MORE` 时，DMA 可能仍在继续。收到 `F_NOTIF` 后才能释放 `RefWireSlabHandle`。只对至少 16 KiB 的数据块启用零拷贝。
8. **1–3 个包无需构造批次。** 一两个包时，直接调用 `::writev`/`::sendto` 更快。参照第 6.4 节设置 `io_uring` 批处理阈值。
9. **仅在 Linux 上用 `SO_REUSEPORT` 对 UDP 分片。** 实测 macOS/BSD 路径可能把所有包交给同一个套接字，无法按四元组均衡分配。
10. **确认指针互不重叠时显式标注。** `uint8_t*` 可能与任意类成员指向同一内存。对独立的输出指针加 `__restrict`，便于编译器将值保留在寄存器中并自动向量化。
11. **整理缓冲区前先写完借用的 `iovec` 片段。** 原地解密后，须先完成分散写入，再执行 `memmove` 或其他会覆写 `in.buf` 的操作。
12. **使用消毒器构建时保留断言。** CMake 的 `RelWithDebInfo` 默认追加 `-DNDEBUG`，会移除 `assert(fn())` 及其中的副作用，可能导致误导性的空指针失败。`ASan + UBSan` 构建须显式传入 `-DCMAKE_BUILD_TYPE=""` 和 `-UNDEBUG`。
13. **让 H2 帧恰好放入 TLS 记录。** 默认 `MAX_FRAME_SIZE = 16384` 的载荷加 9 B H2 头部共 16,393 B。单独发送时拆成 16,384 B 和 9 B 两条 TLS 1.3 明文记录，记录处理次数翻倍，系统调用也可能翻倍。将 XHTTP DATA 限为 16,375 B（16,384 − 9），用 `seal_two_into` 和一次 `::send()` 打包最多四帧（载荷共 65,500 B）。实测 XHTTP `stream-one` 下行优化前 CPU 为优化后的 3.63–4.50 倍，优化后与裸 TCP 加 TLS 1.3 的差距在 0.2% 以内。
14. **稳定的阻塞流避免试探性读取。** 当读端较快时，在 `poll()` 前执行 `recv(MSG_DONTWAIT)` 常返回 `-EAGAIN`。`poll + recv` 由此变为 `recv(EAGAIN) + poll + recv`，两次调用变成三次，实测 XHTTP 上行性能损失 21%。一次性设置 `SO_RCVTIMEO = 5s`，稳定阶段每次读取只调用一次阻塞的 `::recv()`，仍可定期检查超时。
15. **确保会再次收到就绪通知时，流短读后停止本轮读取。** 在 `kqueue`/`epoll`/`io_uring` 的有界回调中，例如 `for (round = 0; round < 4)`，若 `got < requested`，再读一次通常只会返回 `-EAGAIN`。这次额外系统调用使 VLESS TLS 1.3 下行多用约 2% 系统态 CPU。该做法不适用于 `splice`（第 44 项）。
16. **Vision 仍可能进入 `kCommandDirect` 时暂不启用 `kTLS`。** Linux 的 `setsockopt(SOL_TCP, TCP_ULP, "tls")` 一旦挂接 `SOL_TLS` 层便无法移除。检测到内层 TLS 1.3 后，可能需要移除外层加密以使用裸 `splice()`，因此过滤期间须关闭 `kTLS`。
17. **按队列压力扩充工作线程池。** 连续提交 XHTTP `StreamUp` 和 `Download` 时，两个任务可能在工作线程递减 `idle_workers_` 前都看到同一个空闲线程。只检查 `idle_workers_ == 0` 会让一个任务排队，而另一个任务等待它。扩容条件应为 `queue_.size() > idle_workers_ && total_workers_ < max_workers_`。
18. **打破回调的循环引用。** 若 `FullConeUdpLeg::sub` 的 `send_fn_` 按值捕获 `shared_ptr<FullConeUdpLeg>`，或事件循环会话持有其所有者 `MuxSubStream`，两个对象可能都无法销毁。反向引用使用 `std::weak_ptr`。macOS 的 `/usr/bin/leaks --atExit` 检查要求 `0 leaks`。
19. **避免每个 XUDP 数据报都唤醒一次条件变量。** 500 Mbit/s、每包 1,200 B（约 52,000 pps）时，经 `mutex + ring + cv_.notify_one()` 唤醒中继线程再调用 `sendto`，每秒额外产生约 50,000 次 `futex` 调用。通过 `Outbound::dial_native` 和 `try_adopt_native_udp_fd` 接管后，承载线程调用非阻塞 `::send(udp_fd)`，四分片事件循环接收应答。CPU 从 48.77% 降至 36.02%。同期官方 Xray 为 80.77%（记录的 Xray/Kerlico 比值为 2.24–2.45）。
20. **保留持久读监听和足够大的缓冲区。** 三种 `io_uring` 用法的表现低于 `epoll`。单次 `POLL_ADD` 每包都重建 `io_poll`/`io_kiocb`。每流缓冲区从 64/128 KiB 减半至 32/64 KiB，再立即调用 `writev`，会绕过 `tcp_cork`。将 `POLLIN | POLLOUT` 合并到 `POLL_ADD_MULTI` 中，每次写背压变化都要执行 `POLL_REMOVE + POLL_ADD`。分离读写监听的方法见第 6.4 节。

21. **Linux 6.12 上的管道中继使用就绪通知。** 在非阻塞套接字上，`io_splice()` 不支持 `io_poll`，因此 `IORING_OP_SPLICE` 会把任务交给 `io-wq`。设置 `IO_URING_F_NONBLOCK` 后，`iou-wrk` 线程池跨核执行请求。500M Vision `innerTLS` 下行测试中，系统态 CPU 时间从 `~4.5s` 增至 `15.93s`，约为原来的 3.4 倍。使用 `POLL_ADD_MULTI(FIXED_FILE)` 并直接调用 `::splice()`。
22. **根据记录边界和 L2 容量选择 `PBUF_RING`。** 对于 `16406B` 的 TLS 1.3 TCP 上行记录，`16448 mod 16406 = 42`。固定槽位使 99.75% 的报文失去整条记录零复制的条件，改为执行三次 `memcpy`，用户态 CPU 额外增加 `+2.5%~3.5%`。单分片的环超过单核 512 KiB 的 L2 容量（`64 × 16.5 KiB = 1.05 MiB`）时，L2 未命中还会增加 `+1.6%`。仅对无固定边界的流和自带报文边界的 UDP 使用 512 KiB 的 `PBUF_RING`（`32 × 16 KiB`）及合批的 `IORING_OP_SENDMSG`。有记录边界的 TCP 上行直接读入 128 KiB 的 `wbuf`，在原地解密。
23. **选择 `kTLS` 前先确认网卡卸载能力。** 在 Linux 6.12 的同机 1 Gbps 测试（`AMD EPYC 7K62`，`generic-gcm-aesni-avx`）中，缺少 `tls-hw-tx-offload` 时，Linux `tls_sw` 比用户态 BoringSSL AVX2 多用 `12%~43%` 的 CPU。`kTLS TX + splice` 的代理 CPU 用量为 `18.00%`，比搭配 `io_uring` 的 BoringSSL（`12.61%`）高 43%。`kTLS RX + splice` 为 `20.50%`，对应的 BoringSSL 为 `18.32%`。内核为每条 16 KiB 记录分配一个 `struct tls_rec`，构建 `sg_table`，再用 `kernel_fpu_begin()/end()` 保存和恢复 FPU/YMM 状态。云主机上仅在确认网卡支持硬件卸载，或用 `sendfile()` 发送页缓存中的静态内容时使用 `kTLS`。
24. **挂接 `SOCKHASH` 前排空两端套接字。** `bpf_map_update_elem` 挂接的 `sk_data_ready` 只对后续到达的报文生效。`io_uring` 的 multishot `RECV` 以 `-ECANCELED` 结束后，`sk_receive_queue` 中的残留字节可能使请求响应和回显流停滞。用非阻塞方式排空两端，并在标准 `tcp_ioctl` 仍然有效时对每个描述符调用 `fd_has_rx_ready`。若 `FIONREAD` 返回的可读字节数为正，或零超时的 `poll` 报告 `POLLIN`，则推迟挂接。挂接后，`tcp_bpf_ioctl(FIONREAD)` 和 `tcp_bpf_recvmsg(MSG_PEEK)` 仅检查 `psock->ingress_msg`，即使队列中有数据也可能报告 `0` 或 `EAGAIN`。避免刚挂接就立即解除。按第 26 项的条件，由定时器触发回退到 `::splice()`。
25. **串行执行 multishot `IORING_OP_RECV` 的取消和重新注册。** 使用 `active_recv_gen` 防止两者重叠。在 `ASYNC_CANCEL` 生效前完成的读取已从 TCP 队列取走字节，即使 `recv_gen` 已递增也必须交付这些字节。销毁或关闭连接时，先调用 `::shutdown(fd, SHUT_RDWR)`，再调用 `::close(fd)`。在取消 CQE 到达前直接关闭可能延迟 TCP FIN。在 `close_owner_on_shard` 中立即调用 `submit_now()` 提交取消请求。
26. **挂接 `SOCKHASH` 时保留已确认的 TCP 字节。** `attach_pair` 先后更新两个套接字，间隔约 3 µs。其间 `bpf_sk_redirect_hash` 可能查找失败。在 MTU 为 1500B 的公网中，这会影响 `ServerFinished` 或 `NewSessionTicket` 等 TLS 记录的分段。返回 `SK_DROP` 会丢弃已确认的字节，引发 `SSL: RECORD_LAYER_FAILURE`。字节码必须以 `r0 = SK_PASS` 结束。`sockmap_active_` 生效时，`on_fd_event` 必须忽略满足 `(events & kEvErr) == 0` 的事件，滤掉同一批 `epoll_wait` 中在挂接前捕获的过期 `EPOLLIN`/`EPOLLOUT` 事件。半关闭或错误事件可以立即解除挂接。`on_timer` 解除挂接则要求挂接已满 1 s、本次检查无字节进展，且 `fd_has_rx_ready` 检测到任一套接字有数据可读。
27. **TCP 的 `POLLOUT` 使用单次通知（`multishot=false`）。** Linux 的 `tcp_write_space()` 只有在 `tcp_poll()` 设置 `SOCK_NOSPACE` 后才会唤醒写等待队列。给 `POLLOUT` 使用 `IORING_POLL_ADD_MULTI` 后，后续的 `::splice()` 或非阻塞写入返回 `EAGAIN` 时，内核不会再次调用 `tcp_poll()`，该标志可能一直未设置。写入因此停滞，直至出现 `send timeout`。`POLL_ADD_MULTI` 仅用于 `POLLIN`。通过 `ready_polls` 合并同一批中同一描述符的重复 CQE，避免多次无效的 `::recv(EAGAIN)` 调用。
28. **由分片线程直接发送小批量数据。** 在 `PBUF_RING` 中加密后，若对阻塞的 `carrier_fd` 同步执行 `IORING_OP_WRITEV + submit_and_drain_matching`，或为小批量非阻塞写入再发起异步 `IORING_OP_SENDMSG`（`SendOp`），就会增加 `io_uring_enter`/`io-wq` 之间的交接和一次 CQE 往返。在 MTU 为 1500B 的公网中，直接调用非阻塞 `::sendmsg` / `::writev` 并在同一轮回收槽位，使 Mieru TCP 下行的 `io_uring` 代理 CPU 从 `23.19%` 降至 `15.98%`（整机 CPU `53.77% -> 36.59%`）。VLESS `rawTCP` 下行整机 CPU 为 `42.50% -> 37.13%`。`update_entry_events` 中应避免重复调用 `register_fixed_fd`，否则会泄漏全部 512 个固定文件槽位，并导致 `IORING_REGISTER_FILES_UPDATE` 的锁争用加剧。
29. **入站快于出站时，限制 H2 接收窗口。** XHTTP 的 `kAdvertiseWindow = 16 MiB` 在回环上工作正常。在 `1.23G -> 932M` 的公网速率差下，4 条流的 `target_tx_pending_` 累积了 `54.5 MB` 的 RSS，超过 Xray 的 `44.6 MB`。`1.5 MiB` 的窗口低于 `ContiguousByteRing` 按 2 的幂次分配的 `2 MiB` 容量，避免扩容到 `4 MiB`。配合 `256 KiB` 阈值并在 `<= 512 KiB` 的低水位增量更新窗口后，933 Mbps 下的 RSS 降至 `22.6 MB`。
30. **按客户端接收缓冲区控制 UDP 下行突发流量。** 单流回环中一次突发 `131 KiB`（104 个报文）可以正常交付。公网中 4 条流同时发送 `524 KiB` 时，Linux 客户端默认配置 `net.core.rmem_max=212 KiB` 下的 `212 KiB` `SO_RCVBUF` 发生溢出，丢包率达 12%（615,000 次 `RcvbufErrors`），吞吐量随之下降。将每条流限制在 `<= 24` 个报文（`32 KiB`），发送节奏的提前窗口为 `400µs`，突发时间片为 `500µs`。Linux 5.11+ 上，`epoll` 路径用 `epoll_pwait2` 的纳秒超时处理 `< 10ms` 的等待。客户端 `RcvbufErrors` 降至原来的 1/8，丢包率为 `12% -> 1.5%`，公网 Mieru UDP 下行吞吐量变化为 `+54%`。
31. **归还接收缓冲区前先提交取消请求。** 下游返回 `EAGAIN` 使发送环积压时，无界的 `submit_and_wait` 循环可能持续消费新的 `c_tail`。如果 multishot `RECV` 仍然活跃就归还 `PBUF_RING` 槽位，快速上游会在同一轮中反复填满槽位，直至 `ContiguousByteRing` 耗尽内存。每轮只处理入口处的 `c_tail` 快照。设置了 `has_pending_cancels_` 时，必须先用 `submit_now()` 提交 `IORING_OP_ASYNC_CANCEL` 的 SQE，再调用 `commit_pbuf_tail()`。分别按 `256 KiB / 64 KiB` 高低水位暂停和恢复读取。`on_fd_event` 先处理 `kEvWrite`，再处理 `kEvRead`，避免新生成的 TLS 1.3 密文越过待发记录，引发 `BAD_RECORD_MAC`。同一描述符上不得混用同步 `::recv` 和 `proactor_recv_mode`。
32. **按块调用 Vision `filter_tls`。** 每次写入 `128 KiB` 只递减一次 `packets_to_filter`，会让约 1 MiB 的明文流量停留在 `Path C`，反复执行分块、填充、`std::vector` 分配和清零。`M_MMAP_THRESHOLD = 64 KiB` 时，频繁的 `mmap`/`munmap` 会争用页表锁。对齐 Xray 的 `ReshapeMultiBuffer(8171) + XtlsFilterTls` 行为，将每块限制为 `<= 8171B`。非 TLS 流写入 `128 KiB` 时会在第 8 块发出 `kCommandEnd`。使用零分配的 `VisionCodec::seal_write_into`，在 `unpad_finished()` 返回真值的同一轮切换到 `Path B`，并行原地解密 16 条记录。两个方向都退出填充后，调用 `vision_.reset()`。本地 `REALITY + VLESS Vision, plain payload` 的吞吐量从内存压力下的 6.87 Gbps 升至 `33.60 Gbps`（`MaxRSS 7.81 MB`）。
33. **严格执行 HTTP/2 接收窗口和 `PacketUp` 背压限制。** 即使已通告 `1.5 MiB` 窗口，`H2Connection` 也必须对每个 `DATA` 帧同时检查 `raw_data_len <= conn_recv_window` 和 `raw_data_len <= st->recv_window`。超限时发送 `GOAWAY(FLOW_CONTROL_ERROR)` 并立即断开底层连接。流重置或最终释放时，将 `st->recv_buf` 的未读字节额度归还给 `conn_recv_window`，包括收到 `RST_STREAM` 或提前响应 HTTP `413/400` 的情形。正常关闭的流按第 39 项保留数据，供调用方读完。XHTTP 的多个 POST 请求并发调用 `VlessXhttpReactorSession::push_uplink_direct` 时，在 `2 MiB` 处用条件变量延迟响应，限制客户端并发量。另设 `8 MiB` 的硬上限，并将待处理的 `accept` 握手限制为 `kMaxInflightHandshakes = 2048`，控制下游缓慢或突发连接时的内存占用。
34. **保证休眠与唤醒握手中两个标志的访问顺序。** 在支持 `FEAT_LRCPC` 的 ARMv8.3+ 处理器（Apple Silicon 和 Neoverse）上，`store(memory_order_seq_cst)` 可编译成 `STLR`，`load(memory_order_acquire)` 可编译成 RCpc 指令 `LDAPR`。处理器允许将 `STLR(A = 1)` 与后续 `LDAPR(B)` 重排。在 `sleeping` / `has_work` 或 `caller_waiting` / `done` 握手中，这可能导致线程错过唤醒并无限等待。两个标志都使用 `memory_order_seq_cst`，并插入 `std::atomic_thread_fence(std::memory_order_seq_cst)`（`DMB ISH` / `MFENCE`）。持有同一把互斥锁时发出通知。工作线程池使用第 37 项所述的 `notify_all()`。
35. **将延迟发送的请求头与套接字写锁分开管理。** `VlessClientTcpStream` 在第一次 `write()` 时一并发送请求头。若 `read()` 为等待 `req_header_pending_` 清除而尝试获取 `write_mutex_`，并发的 `write(>= 256 KiB)` 可能已持有该锁且阻塞在 `send()` 中。客户端就无法读取对端回显来重新打开接收窗口。改用 `header_mutex_` 保护请求头状态。在进入阻塞式套接字 I/O 前取走请求头、清除标志并唤醒 `header_cv_`。
36. **为 `io_uring` 的各类事件分别维护代次。** 每次单次触发或重新注册 `POLLOUT` 都会递增共享的 `uring_gen`，可能使同一描述符上仍然有效的 `POLL_ADD_MULTI(POLLIN)` 或 multishot `RECV` 的完成事件失效，导致连接停滞。分别使用 `uring_read_gen`、`uring_write_gen` 和 `uring_active_recv_gen`。在同步 `submit_and_drain_matching` 批次中，若对端读取缓慢，阻塞的 `IORING_OP_READV` 或 `SENDMSG` 可能卡住整个分片。给可能阻塞的描述符设置 `O_NONBLOCK`，并在支持该标志的套接字操作中传入 `MSG_DONTWAIT`。
37. **向工作线程池和会话队列广播通知。** 在受影响的 `glibc 2.25..2.35` 范围内（包含部分 RHEL 8/9 和 Ubuntu 20.04/22.04 部署），`pthread_cond_signal`（`notify_one()`）在 G1/G2 等待组切换时可能丢失唤醒（`glibc BZ #25847`）。`Linux 5.14 + glibc 2.34` 负载测试复现了连续两次调用 `cv_.notify_one()` 却未唤醒任何 `cv_.wait` 等待线程的情形。服务器线程池和协议队列使用 `notify_all()`（`pthread_cond_broadcast`）。只有一个等待线程时只唤醒该线程，多个线程等待时可避免上述唤醒丢失和突发流量下的饥饿。
38. **可靠 UDP 会话的重传窗口为空时仍需探测。** 所有请求报文均收到确认后，如果客户端静默等待回复，NAT 或防火墙可能在 `nf_conntrack` 的 30 s 超时后清除映射。若没有新数据报，已关闭的端口可能不会触发 `ICMP Port Unreachable`，已连接的套接字就会一直等待到会话空闲超时。会话打开且 `flights_.empty()` 时，每隔 `5s` 发送一个 0 字节的幂等 `AckClientToServer`，不更新 `last_activity_ns_`。这样既能维持映射，又能保留 60 s 的空闲回收时限。如果网络返回上述 ICMP 错误，套接字可在毫秒级时间内报告 `ECONNREFUSED`。
39. **HTTP/2 正常半关闭后保留未读数据。** 在时延为 70–180 ms 的跨洋链路上，`close_write()` 设置 `sent_eof = true` 后，最后几个回显的 `DATA` 帧可能与 `END_STREAM` 在同一次 TCP 突发中到达。若 `maybe_erase_stream_locked` 一遇到 `sent_eof && recv_eof` 就调用 `recv_buf.clear()`，可能在 `read_body` 之前丢弃末尾的 `16~64 KiB`，导致 `premature EOF`。仅在 `st->reset` 时立即清空未读数据并归还额度。正常结束时只从活跃流表移除流 ID，让调用方继续读完 `H2StreamState::recv_buf`。若 `~H2Stream()` 先执行，则在析构时将剩余额度归还 `conn_recv_window`。`refund_send_window` 释放未使用的发送额度时，还需唤醒同一复用连接上等待 `conn_send_window` 的其他流回调，包括 Xray XMUX。
40. **串行处理 `DirectDataSink` 交接和分片交付。** XHTTP 从握手期的缓冲读取切换到 `direct_sink` 时，如果等 `set_direct_data_sink` 释放 `H2Connection::mutex` 后才把 `buffered_out` 写入 `target_fd`，另一核心上的 `direct_sink(next_frame)` 就可能抢先交付下一帧。在 `32 KiB` 交接处，这会使字节从 `32742B` 偏移开始错位，即首批读取的 `32768B` 减去 `26B` 的 VLESS 头。在注册接收端和完整写出缓冲数据期间持续持有 `uplink_serial_mu_`。并发的 `PacketUp` 工作线程即使在锁内递增 `next_seq`，也可能在锁外乱序调用 `sink`。在 `XhttpSessionLane` 中用 `sink_draining` 确保同一时间只有一个线程按序交付分片。

41. **等最后一个等待线程退出后再关闭监听器。** 先关闭描述符可能使尚未结束的 `poll` 或 `accept` 操作转向一个刚分配的套接字，原子存储描述符编号也无济于事。macOS 上对监听器调用 `shutdown` 可能返回 `ENOTCONN`。用共享的[监听器辅助函数](architecture.md#监听器生命周期)唤醒所有等待者。连接可能在就绪与 `accept` 之间消失，因此监听器应使用非阻塞模式，在 BSD 上将新接收的套接字恢复为阻塞模式。UDP 就绪后使用 `MSG_DONTWAIT` 接收。若 `accept` 因描述符耗尽而失败，重试前只等待停止管道，最多 100 毫秒。未接收的连接会使监听器持续可读。
42. **阻塞式 TLS 读取不能因为已消费数据的尾游标而扩容。** 如果 REALITY 读取器在尾部不足 16 KiB 时才整理缓冲区，却在余量不足 64 KiB 时就扩容，落在这两个阈值之间的短读会反复复制已消费的前缀并使缓冲区翻倍。消费所有完整记录后，最多只剩一个不完整帧。当尾部容不下一个最大记录（5 + 16640 B）时，仅移动该帧，让 `recv` 使用剩余空间。只有大块读取才需要扩容，直接扩至 256 KiB 上限，切勿为保留已消费的前缀而扩容。区分进程的 `VmHWM` 与 cgroup 的 `memory.peak`，用固定容量断言捕获增长。仅在关闭连接时查泄漏会漏掉这类问题。
43. **每个 TCP 方向只保留一个读取者。** 在 `PBUF_RING` 的一批读取结束前，若 VLESS 的 `POLLOUT` 回调同步调用 `readv`，后封装的 TLS 记录可能越过已排队的记录，导致接收端校验失败。即使出现 `-ENOBUFS`，重新启用多次触发的 `RECV` 之前，读取权仍归该 `RECV`。可写通知只排空积压并恢复读取监听。切换到直通模式前，等待取消操作完成并排空在途数据。半关闭前也要检查整个发送队列。
44. **`splice` 返回的字节数较少，不代表 TCP 队列已空。** 请求数量尚未满足时，管道可能已经用尽页槽，`io_uring` 多次触发的 `POLLIN` 也不保证为剩余字节再次通知。直通读取应持续到 `EAGAIN`、EOF 或写入受阻。若本轮预算耗尽，将描述符放回 `carry_reads`。排查停滞时，同时检查两端的接收队列和读取线程栈。
45. **按协议版本选择 TCP 分片大小。** 经典 Shadowsocks 的长度字段只有 14 位可用，SIP022 可用完整的 16 位，因此 SS2022 可以将 65,264 B 的写入封装成一帧。发送和接收缓冲区都要能容纳最大载荷、首包盐值、头部和认证标签。余量足够时直接追加数据。原生阻塞式 TCP 下行通过 `SO_RCVTIMEO` 检查空闲状态，省去每次读取前的 `poll`。
46. **在不同阶段执行 `shutdown` 和 `close`。** SOCKS UDP 接收线程可能已从 `poll` 获取原描述符。清理时先阻止新发送，再唤醒接收线程并等待 `join` 返回，最后调用 `close`。这样旧线程不会读到复用该描述符的新套接字中的数据。
47. **只在插入 DNS 缓存时分配键。** 规范化的 DNS 名称最长 253 字节。在栈缓冲区中追加一字节地址族标记，用临时 `std::string_view` 查询以自有字符串为键的映射表。持锁一次，在 A 与 AAAA 查询之间只改标记。复制前先检查长度。返回给调用者的地址向量仍拥有自己的存储。统计分配次数时，既要测短名称，也要测超过标准库字符串内联容量的名称。
48. **只合并已就绪的数据，保留载体要求的边界。** 有界帧读取器可将当前载荷借给同步消费者。若消费者在下次填充后还要保留某些字节，必须复制这些字节。普通 TLS 每帧最多含 16,377 字节载荷和 7 字节头部，四个已就绪的帧刚好可放在一次 64 KiB 写入中，每条 16 KiB 记录装一帧。不要等待凑满批次。对 ShadowTLS 等依赖独立边界的载体，保留分次写入。
49. **首次写入较大载荷前释放握手锁。** 若某方向在套接字写满时持有锁，对端可能阻塞并等待反向流量排空。先发布头部状态并唤醒读取者，再持写锁发送剩余载荷。短读时保留已认证的报文缓冲区，直到未读尾部消费完毕。UDP 数据报直接交给等待中的读取者，读取者忙时限制排队数量。
50. **遵守 QUIC 回调预算和缓冲区生命周期。** 在写回调提供的缓冲区中直接编码分片，按首次可用预算确定布局，部分写入后从保存的偏移继续。试用 `readf` 时，复制量不得超过目标环形缓冲区的可用空间，只报告实际消费的字节数。部分消费的帧即使携带 FIN，也须等最后一字节被接收后再处理结束标志。回调返回后借用的帧即失效。Hysteria 2 使用直接 UDP 写入器。[本地对比](#76-本地协议测量)还评估了另一种 TCP 读取器与环形缓冲区组合。
51. **缩短借用视图以裁掉隧道填充。** 将解密后的字节范围以 `std::span<const uint8_t>` 交给 [IP 数据包检查函数](architecture.md#借用的-ip-数据包)。接收缓冲区已经持有这些字节，无需再构造临时向量。只转发缩短后的范围，且在下一次填充前完成使用。

52. **HTTP/2 双方的发送缓冲区都满时，读取者仍需继续排空数据。** 在 [VLESS XHTTP](https://github.com/kerlico/vless/blob/main/docs/zh/design.md#xhttp-全双工写入) 中，若读取者等待传输写锁以发送窗口更新，两个方向都可能停滞。持连接状态锁将控制应答入队，释放锁后再做传输 I/O。每个连接用一个控制线程将输出与 DATA 和 HEADERS 串行化。DATA 发送方在每批发送前排空控制应答，避免饥饿。写入者取走批次时计入接收额度。排队和在途控制数据分别限制为 16 KiB，超限时中断传输。每个连接的额外工作线程申请 256 KiB 栈。测试时阻塞双方 DATA 写入，在背压解除后确认控制帧和载荷都能继续传输。
53. **`lsquic_conn_set_min_datagram_size` 为 `0` 时，未填满的 QUIC ACK 包可能使原本完整的 UDP 数据报需要分片和额外分配。** `lsquic` 的 `write_datagram` 用 `pf_datagram_frame_size(ifc_min_dg_sz)` 调用 `lsquic_send_ctl_get_packet_for_datagram`。当 `ifc_min_dg_sz == 0`（`need = 3`）时，它会复用尚有余量的 ACK 包。例如剩余 `800 B` 时，`1000 B` 的 Hysteria 2 数据报（含报文头共 `1024 B`）会拆成 `2` 个 QUIC 包，接收端还要通过 `malloc` 和 `free` 重组。执行 `write_datagram` 前，将 `lsquic_conn_set_min_datagram_size` 同步到队首缓冲块的帧长（`<= 1100 B`，仅当对端传输参数拒绝时回退到 `0`）。这样 `lsquic` 分配新包即可完整发送 `<= 1000 B` 的数据报。`500 Mbit/s` UDP 上行测试中，服务端用户态 CPU 从 `7.57%` 降至 `5.14%`，重组分配次数降至 `0`。
54. **引擎接管的 QUIC TCP 下行套接字移除系统 `kEvRead` 监听前，须启用 `lsquic_stream_wantwrite(1)`，每轮最多注入 `32 KiB`。** 接管的 TCP 套接字根据 `hy2_lsquic_stream_write_avail(s)` 将数据直接送入 `lsquic_stream_write`。窗口耗尽后 `write_avail == 0`。若清除 `kEvRead` 却未启用 `lsquic_stream_wantwrite(1)`，后续 `MAX_STREAM_DATA` 帧不会唤醒下行读取者。在 `downlink_eof` 之前，两种通知至少保留一种。每条流每轮最多 `32 KiB`（约 `24` 个 QUIC 包），四条并发流每轮最多 `128 KiB`，低于客户端默认的 `212 KiB` UDP `SO_RCVBUF`。
55. **向 `lsquic` 提供 `ea_pmi` 消除 `stock_pmi` 的逐包 `malloc` 和 `free`。** 引擎私有的 `Hy2PackoutPool` 使用按 64 字节对齐的 `2048 B` 缓冲块，稳态不必为每个加密包分配内存。遇到 `EAGAIN` 时，`lsquic` 会保留 `po_enc_data` 直到 `lsquic_engine_send_unsent_packets()` 或 `lsquic_engine_destroy()`，所以池必须比引擎活得更久。Salamander 等外层 UDP 混淆要写入独立的临时缓冲区，原地修改 `po_enc_data` 会使延迟重试重复混淆。
56. **跨事件循环分片的栈上 `std::condition_variable` 屏障要在释放互斥锁前调用 `notify_all()`。** 在逐分片同步清理（`for (auto& shard : shards) shard.close_owner_sync(owner)`）中，`done_mu`、`done_cv` 和 `bool done` 位于调用者栈上。若分片线程先设 `done = true`，释放 `done_mu` 后才执行 `done_cv.notify_all()`，调用者可能在间隙获取锁，发现 `done == true` 后直接退出 `close_owner_sync`，并在相同栈地址为分片 `i + 1` 初始化新的 `done_cv` 和 `done = false`。分片 `i` 的延迟通知此时就会与复用的 `pthread_cond_t` 发生竞争。`ss2022_shutdown` 在 16 路并行清理时曾在内存已显示 `done == 0x01` 的状态下停滞。在 `std::lock_guard<std::mutex> dlock(done_mu)` 作用域内发出通知，保证工作线程释放锁后不再访问这三个对象。
57. **每包盐值的重放过滤使用两级带密钥的平坦哈希表，`kqueue` 利用 `ev.data` 省去末尾返回 `EAGAIN` 的 `recv`。** 两代 `std::set<SaltKey>` 红黑树各保存 `65,536` 个盐值，共分配 `131,072` 个堆节点。经典 Shadowsocks 的 `500 Mbit/s` UDP 测试中，物理内存约 `13.9 MiB`，处理器 CPU 时间的 `38%` 花在沿指针比较。两代 SwissTable 风格的平坦表每槽使用 `1 B` 标签和 `8 B` 单块带密钥 BLAKE3 指纹，共 `9 B/slot`。按 `2,048 -> 131,072` 两级扩容，避免 `libmalloc` 分配数 MiB 的中间重哈希缓冲区。轮换时原地交换底层数组。经典 UDP 物理内存降至原来的约 27%（`13,960 -> 3,808 KiB`，相差 `3.67` 倍），稳态零分配。接管的 `kqueue` UDP 下行套接字从 `EVFILT_READ` 的 `ev.data` 队列字节数中扣除已消费载荷。只有一个数据报时读完即停，每包省去一次末尾 `EAGAIN` 的 `recv`。若此时另有数据报到达，水平触发的 `EVFILT_READ` 仍会再次通知。
58. **等接管的 TCP 上行缓冲区排空后再设置 `STREAM_U_READ_DONE`。** `lsquic` 同时设置 `STREAM_U_READ_DONE` 与 `STREAM_U_WRITE_DONE` 后会触发 `on_close`。若 TCP 目标已半关闭下行（`lsquic_stream_shutdown(s, 1)`），此时收到 QUIC `FIN`（`lsquic_stream_read == 0`）便调用 `lsquic_stream_shutdown(s, 0)`，下次 `lsquic_engine_process_conns` 就会调度 `on_close`，不等待 `lsquic_stream_close(s)`。这会关闭 `adopted_fd` 并丢弃因目标窗口过小而滞留在 `uplink_ring` 中的字节。接管的服务端流收到 QUIC `FIN` 时只调用 `lsquic_stream_wantread(s, 0)`，将接管前的 `rx_paused` 状态传给 `quic_rx_paused`。从 `epoll` 移除双向已关闭（`RCV_SHUTDOWN | SEND_SHUTDOWN`）的套接字，避免持续收到 `EPOLLHUP`。等待 `uplink_ring` 排空且 `shutdown(adopted_fd, SHUT_WR)` 完成后再调用 `lsquic_stream_close(s)`。
59. **原生流的生命周期独立于分发线程。** 隧道移交成功后，套接字归[转发分片](architecture.md#原生隧道流)所有。TCP 每次最多使用剩余窗口中的 64 KiB 额度。还有在途字节且窗口不足一个 MSS 时暂停读取，直到 ACK 恢复额度。若已不可能收到 ACK，允许使用较小窗口或发送一个窗口探测字节。分片持流锁保存重传数据，解锁后从借用的读取缓冲区逐包构造输出。在[本地对比](#76-本地协议测量)的一种运行顺序中，另存整批自有数据包会提高物理内存占用。
60. **切换到直接 AEAD 处理前，先刷出延迟发送的 TLS 1.3 `NewSessionTicket`。** BoringSSL 服务端可将 TLS 1.3 `NewSessionTicket` 记录推迟到首次应用写入。握手完成后，调用 `SSL_write(ssl, nullptr, 0)` 将排队的握手后记录经 BIO 写出，再提取流量密钥并释放 `SSL*` 和 `BIO_s_mem`。若省略刷新，`EVP_AEAD_CTX` 直接封装的记录可能越过缓冲中的票据，导致对端校验失败。
61. **接管套接字时同时使用 `MSG_DONTWAIT` 和 `O_NONBLOCK`。** 对设置了阻塞超时（`SO_RCVTIMEO` / `SO_SNDTIMEO`）的套接字，不能只依赖单次调用的 `MSG_DONTWAIT`。将描述符交给事件循环分片前，用 `fcntl` 设置 `O_NONBLOCK`，确保 macOS XNU 和 Linux 都遵守非阻塞要求。
62. **考虑 macOS arm64 上 `16,384 B` 的物理页边界，只在 Linux 分配专用批处理缓冲区。** 在 macOS arm64 上，热路径中的 `AlignedRawBuf` 每跨过一个 `16 KiB` 边界，每个活跃会话都可能多占一个物理页。例如将 OpenVPN 的 TCP 接收缓冲区从 `32,768 B` 扩至 `49,152 B` 或 `81,922 B`，节省的系统调用却很少。macOS 没有 `sendmmsg`，为其分配 `TxBatch` 暂存区会增加 `16–49 KiB` 内存而无法减少系统调用。将 `TxBatch` 限定在 `#ifdef __linux__` 中。
63. **接管和未接管的转发路径都要独立维护各方向的半关闭状态。** 多路复用入站流的 `write()` 不得受 `remote_eof_` 限制。客户端通过 `Outbound::dial_landing` 转发或在原生接管完成前发送 `close_write()`（`CmdFin`）后，仍然需要完整的下行响应。`write()` 只检查本地或下行是否关闭（`local_closed_ || down_closed_`）。
64. **解除目标流对关联状态的直接依赖，避免引用环。使用 `/usr/bin/leaks` 时通过 `execv` 启动进程。** 父关联通过 `shared_ptr` 持有目标，清理期间延迟执行的事件循环 `add()` 任务和落地线程可能仍在运行。共享一个无环的原子信号结构（`AssocSignal`，含 `stopping`、`last_activity_sec` 和 `relay_fd`），不要直接引用 `State` 内部成员。在 macOS 26.5.1 上，只调用 `fork()` 而不执行 `exec()` 会在子进程留下 14 个分配器条目（`4,096 B`）。检查服务端子进程泄漏时应组合使用 `fork()` 和 `execv()`。
65. **不要将 `IORING_REGISTER_FILES_UPDATE` 与常驻或长时间多次触发的 `io_uring` 操作混用。用事件循环接管 UDP 扇出目标。** Linux 6.x（`io_uring/rsrc.c`）更新固定文件时将 `ctx->rsrc_node` 轮换到 `ctx->rsrc_ref_list`。`io_rsrc_node_ref_zero()` 从 `list_first_entry` 开始严格按先进先出顺序调用 `fput(file)`（`if (node->refs) break;`）。若使用 `IOSQE_FIXED_FILE` 在 `wake_pipe_[0]` 上维持常驻多次触发的 `IORING_OP_POLL_ADD`，或维持长期多次触发的 `RECV`，队首 `io_rsrc_node` 会一直被占用，后续关闭的已接管 TCP 套接字也无法释放，每个约占 4.5 KiB 不可回收的内核内存。在一台双核 Linux `6.12.122` 主机上，6.5 小时后观察到 `TCP: alloc` 为 `15,065`、`file-nr=15,904`、`slab_unreclaimable` 为 `41.5 MiB`。这类环使用普通描述符，撤销注册时立即提交排队的 `POLL_REMOVE` / `ASYNC_CANCEL` SQE，避免为每条新接收的 TCP 载体单独分配 `io_uring`。UDP 扇出目标不独占线程，并设置每会话上限（`MieruUdpRelayReactor`、`kMaxUdpTargetsPerSession = 256`、`kMaxMuxUdpLegs = 512`）。创建线程时处理 `EAGAIN`。
66. **`VLESS Encryption`（`mlkem768x25519plus`）使用接受原始上下文的 BLAKE3 KDF、预展开的静态中继密钥和无后台线程的分片式 0-RTT 票据缓存。** Xray-core 会将含 `0x00` 的二进制上下文传给 `lukechampine.com/blake3.DeriveKey`。按 C 字符串处理的 `blake3_hasher_init_derive_key` 遇到首个 NUL 就会截断，导致派生结果错误，因此使用 `blake3_hasher_init_derive_key_raw`。静态中继链在启动时预展开每一跳的 `AES-256-CTR` `AES_KEY`，并缓存以 `"VLESS"` 初始化的 `blake3_hasher` 原型。每一跳的 `lastCTR` 先加密下一跳的 `32 B` `hash32`（密钥流偏移 `0..32`），再处理下一跳密钥份额的前 `32 B`（偏移 `32..64`）。校验目标为 `keys_[j + 1].hash32`，不能误用 `keys_[j].hash32`。0-RTT 票据保存在 `16` 个 `alignas(64)` 分片中，按 FIFO 淘汰，每片上限为 `1024/shard`，每 `60 s` 按需清理过期项。`nfsKey` 重放集合内联八个槽位，溢出后转入最多 `4096` 项的 `FlatHashMap`。
67. **Vision 的 `kCommandDirect` 分三种模式，`HeaderXorFilter` 以 64 字节分块并使用 `xor_5_fast`。** 当 `VLESS Encryption` 采用 `random` 模式（`xor_mode == 2`）时，内层 TLS 的五字节记录头仍需异或处理，因此 Vision `kCommandDirect` 不能将原始套接字交给 `SOCKHASH` 或 `splice()`。此时进入 `DirectMode::XorHeadersOnly`，释放 `EVP_AEAD_CTX` 和临时缓冲区，仅保留按 `64 B` 缓冲的 `HeaderCtr`（`xor_5_fast` 检查 `pos_ + 5 <= 64`，每个首部约四条指令）。每次 `::recv()` 都要还原首部，包括合并尾部时。并行 AEAD 封装后按顺序处理发送首部。嵌套在 `REALITY` 内时用 `DirectMode::KeepOuter` 停用内层 AEAD，保留外层 TLS 1.3。若 1-RTT `random` 客户端直接读走 `peer_padding_remaining_` 字节而未调用 `rx_xor_inplace`，将 `rx_skip` 初始化为 `0`，避免重复跳过 `peer_padding_remaining_`。0-RTT 在 `total_plain == 0` 时刷新 `pre_write_`，仍要对 `pre_write_` 调用 `tx_xor_inplace`。
68. **后台解析失败后释放任务状态。** `PortForwardManager` 的 UDP 规则同一时间只允许一个刷新任务。若上游回调抛出异常，必须清除正在解析的标志并处理等待队列。仅归还全局任务名额会使该规则无法再刷新。保持过期地址可用时，仍应遵守失败后的重试间隔。
69. **连接清理后仍需识别迟到的重置报文。** 对端最后一个 TCP 重置报文到达时，转发连接可能已经退出。仅在活跃连接表未命中且收到重置报文时检查最近关闭的客户端五元组。普通主机数据不需要扫描历史记录。
70. **热重载绑定相同端口前，先停止已修改的监听型链路。** 在 `Server::reload()` 中，若 `"listen"`、`"both"` 或 `p2p` 类型的 `PeerLink` 保留原 `listenPort` 并修改其他配置，在旧监听器关闭套接字前启动新链路会触发 `EADDRINUSE`。先停止已删除的链路，并在启动替换实例前停止带监听器的已修改链路；若替换实例启动抛出异常，则按保存的 `LinkConfig` 恢复原链路。
71. **探测延迟发送的 TLS 1.3 `NewSessionTicket` 时启用会话缓存、ALPN 并发送首笔客户端请求。** 客户端未通告 `psk_key_exchange_modes`（`0x002d`，通过 `SSL_SESS_CACHE_CLIENT` 启用）时，BoringSSL 和 Go TLS 1.3 服务端不会签发票据，且可将已排队的票据推迟到服务端首次 `SSL_write` 时一并刷出。`probe_target_post_hs` 通告 `ALPN = {"h2", "http/1.1"}`，发送 HTTP/2 连接前导或 `HEAD /`，通过 `SSL_CTX_set_msg_callback` 仅记录 `kHsNewSessionTicket` 消息在线上的记录长度，并在校验完 `ClientFinished` 后才发出镜像票据（RFC 8446 §4.6.1）。

### 7.3 验证要求与 `mieru` 测量结果

每次数据面优化提交都必须通过以下四项检查。

1. 运行 `ctest --test-dir build --output-on-failure`，确保完整的协议回归测试全部通过。测试应覆盖短读、半关闭 `EOF`、阻止重放、时间窗口切换、乱序、丢包恢复和跨实现测试向量。
2. 确认 macOS 的 `/usr/bin/leaks --atExit` 报告 `0 leaks`，并在高并发连接与断开压力测试结束后，确认活跃文件描述符数量完全恢复至初始值。
3. 在两个独立的临时目录中，分别使用 `-fsanitize=address,undefined -fno-omit-frame-pointer -UNDEBUG` 和 `-fsanitize=thread -fno-omit-frame-pointer -UNDEBUG` 构建。`RelWithDebInfo` 默认包含 `-DNDEBUG`，会消除测试中 `assert()` 调用内表达式的副作用，因此必须显式指定 `-UNDEBUG`。两种构建都要通过全套单元测试，以及畸形帧和并发销毁压力测试。本地压力测试必须限速，并使用 `nice -n 15` 运行。构建目录应避开 Spotlight 索引路径。
4. 在同一主机上进行受控 A/B 测试，按 `100M / 200M / 500M / 1000M × TCP/UDP uplink/downlink` 的组合分别测量 TCP 和 UDP 上下行，每档 10 s。同时记录吞吐量、`User CPU%`、`Sys CPU%` 和 `MaxRSS`。

Linux 6.12 对比测试使用支持 AVX2 的 `4C AMD EPYC 7K62` 硬件和官方 `mita v3.41.0` 服务器，每个方向 8 条流，每档运行 10.0 s。最后一列为给定速率下上游实现与 Kerlico 的资源开销之比。

| 场景 | 官方上游 `mita v3.41.0` | `kerlico v2.3.0 (epoll)` | `kerlico v2.3.0 (io_uring)` | 对比 |
|---|---|---|---|---|
| **TCP 下行 1000M** | `1000.9 Mbps` / CPU `40.70%` (`27.3u+13.4s`) / `18.5 MB` | `1001.1 Mbps` / **CPU `15.90%`** (`7.0u+8.9s`) / `12.6 MB` | `1001.2 Mbps` / **CPU `16.30%`** (`7.0u+9.3s`) / `12.9 MB` | **总 CPU `2.56×` (用户态 CPU `3.90×`)** |
| **TCP 上行 1000M** | `1001.4 Mbps` / CPU `38.30%` (`25.2u+13.1s`) / `24.4 MB` | `1001.2 Mbps` / CPU `17.50%` (`8.9u+8.6s`) / `12.8 MB` | `1001.3 Mbps` / **CPU `16.30%`** (`8.2u+8.1s`) / **`12.9 MB`** | **总 CPU `2.35×`, 内存 `1.89×`** |
| **UDP 下行 500M** | `495.9 Mbps` / CPU `84.90%` (`61.2u+23.7s`) / `20.8 MB` | `492.4 Mbps` / CPU `24.00%` (`12.2u+11.8s`) / `13.6 MB` | `493.8 Mbps` / **CPU `22.10%`** (`12.2u+9.9s`) / **`13.7 MB`** | **总 CPU `3.84×` (用户态 CPU `5.02×`)** |
| **UDP 上行 1000M** | 最高 `692.3 Mbps` / CPU `128.70%` / `112.5 MB` | `882.5 Mbps` / CPU `63.00%` / `13.3 MB` | **`1001.1 Mbps`** / **CPU `56.10%~62.80%`** / **`13.0 MB`** | **仅 `io_uring` 达到并维持 1 Gbps (吞吐量 `+44.6%`), 单位 CPU 的吞吐量 `3.0×~3.3×`, 内存 `8.6×`** |

另一组同机 Linux 6.12 测试在 1 Gbps 下使用 `mieru` 和 `vless` 的完成事件驱动型 `io_uring` 路径。该路径结合固定文件表、常驻 L2 的 `PBUF_RING`、多次完成的 `IORING_OP_RECV` / `IORING_OP_RECVMSG`（`UDP_GRO`）和按批合并的 `IORING_OP_SENDMSG` / `IORING_OP_WRITEV`。

- 高包速率下，`mieru` 的 1 Gbps UDP 上行 CPU 用量为 `39.03%~43.52%`。同机 `epoll` 为 `50.26%~64.98%`（CPU 用量比为 `1.29×~1.49×`），`v2.3.0` 为 `56.1%~62.8%`（`1.44×`）。单位 CPU 的吞吐量为上游 `mita` 的 `>4.5×`。
- 大流量 TCP 回环测试中，64 KiB/128 KiB 读取将系统调用频率控制在 `2k~4k/s`。内核 TCP/IP 栈占系统态 CPU 的 90% 以上，`io_uring` 和 `epoll` 两种后端差异很小。1 Gbps 下，`mieru` TCP 下行 CPU 为 `14.64%~15.64%`（系统态 `8.07s` 对 `9.06s`）。VLESS `rawTCP` 在 1 Gbps 下的下行为 `12.61%~13.27%` 对 `13.11%~13.77%`，Vision `innerTLS` 在 1 Gbps 下的上行为 `7.95%` 对 `8.12%`。

### 7.4 Linux 6.12 上的 `vless` 与 `Xray 26.12.22`

全部 30 个测试点都由官方 `Xray 26.12.22 (go1.27.5 linux/amd64)` 客户端在同一台 Linux 6.12 主机（`4C AMD EPYC 7K62`）上驱动，这些测试点的互操作性通过率为 100%。每次稳态测试使用 4 条并发限速流。服务端分别为 `Xray 26.12.22`、使用默认 `io_uring` 后端的 `kerlico-server` 及通过 `KERLICO_NO_URING=1` 启用 `epoll` 的对照组。Kerlico 在 30 个测试点的 CPU 用量均较低。Xray 的内存用量为 Kerlico 的 3.8×–4.9×。最后一列为 Xray 与 Kerlico 的用量比。

| 协议与场景 | 带宽档位 | 官方 `Xray 26.12.22` 服务端 | `kerlico (epoll)` | `kerlico (io_uring + splice)` | 测量比值（Xray / `io_uring`） |
|---|---|---|---|---|---|
| **Vision innerTLS 下行 (`splice`)** | 1000M | `1009.3 Mbps` / CPU `13.54%` (`1.99u+11.55s`) / `40.3 MB` | `1008.9 Mbps` / `10.15%` (`0.60u+9.56s`) / `8.4 MB` | **`1009.2 Mbps` / `9.76%` (`0.80u+8.96s`) / `8.5 MB`** | **总 CPU `1.39×` (用户态 `2.49×`), 内存 `4.74×`** |
| **Vision innerTLS 上行 (`splice`)** | 1000M | `1000.4 Mbps` / CPU `16.11%` (`4.18u+11.94s`) / `41.1 MB` | `1000.5 Mbps` / `7.95%` (`0.40u+7.55s`) / `8.4 MB` | **`1000.4 Mbps` / `8.55%` (`0.60u+7.95s`) / `8.5 MB`** | **总 CPU `1.89×` (用户态 `6.97×`), 内存 `4.84×`** |
| **Vision rawTCP 下行 (外层 TLS 1.3)** | 1000M | `1006.7 Mbps` / CPU `24.69%` (`9.76u+14.93s`) / `40.7 MB` | `1006.5 Mbps` / `14.34%` (`4.38u+9.96s`) / `9.2 MB` | **`1006.7 Mbps` / `13.74%` (`4.18u+9.56s`) / `9.3 MB`** | **总 CPU `1.80×~2.00×` (用户态 `2.33×`), 内存 `4.38×`** |
| **Vision rawTCP 上行 (外层 TLS 1.3)** | 1000M | `1000.4 Mbps` / CPU `27.27%` (`10.15u+17.12s`) / `41.3 MB` | `1000.5 Mbps` / `18.31%` (`5.77u+12.54s`) / `9.6 MB` | **`1000.3 Mbps` / `18.32%` (`5.97u+12.35s`) / `9.7 MB`** | **总 CPU `1.49×` (用户态 `1.70×`), 内存 `4.26×`** |
| **XHTTP `stream-one` 下行** | 1000M | `1006.8 Mbps` / CPU `50.59%` (`24.50u+26.09s`) / `43.8 MB` | `1006.9 Mbps` / `14.34%` (`4.98u+9.36s`) / `9.9 MB` | **`1006.7 Mbps` / `13.94%` (`5.38u+8.56s`) / `10.3 MB`** | **总 CPU `3.63×~4.50×` (用户态 `4.55×`), 内存 `4.25×`** |
| **XHTTP `stream-one` 上行** | 1000M | `1000.3 Mbps` / CPU `61.30%` (`30.85u+30.45s`) / `43.8 MB` | `1000.1 Mbps` / `24.69%` (`6.37u+18.32s`) / `11.2 MB` | **`1000.3 Mbps` / `23.07%` (`6.17u+16.91s`) / `11.3 MB`** | **总 CPU `2.66×` (用户态 `5.00×`), 内存 `3.88×`** |
| **XHTTP `packet-up` 上行** | 500M | `500.4 Mbps` / CPU `25.27%` (`14.93u+10.35s`) / `55.7 MB` | `500.3 Mbps` / `16.73%` (`4.18u+12.55s`) / `15.8 MB` | **`500.4 Mbps` / `16.33%` (`4.58u+11.75s`) / `14.6 MB`** | **总 CPU `1.55×~2.32×` (用户态 `3.26×`), 内存 `3.82×`** |
| **Vision XUDP (`CommandMux`) 上行** | 500M | `499.8 Mbps` / CPU `80.77%` (`27.85u+52.92s`) / `41.7 MB` | `499.9 Mbps` / `34.84%` (`6.57u+28.27s`) / `9.0 MB` | **`500.0 Mbps` / `36.02%` (`7.96u+28.06s`) / `9.1 MB`** | **总 CPU `2.24×~2.45×` (用户态 `3.50×`), 内存 `4.58×`** |

另一组 Linux 6.12 测试由官方 Xray 客户端驱动，在 Vision `kCommandDirect` 中使用原生 eBPF `SOCKHASH`。`SOCKHASH` 路径使用 `BPF_SK_SKB_STREAM_VERDICT`、`SO_COOKIE` 和原子字节计数器，无需外部依赖。

- 1000M Vision `innerTLS` 下，代理进程 CPU 从 `8.61%~10.12%` 降至 `0.00%~1.83%`（Xray 为 `14.43%~16.24%`）。Kerlico 使用 `RSS 6.8~7.2 MB`，Xray 为其 `5.7×`。上行时整台虚拟机的 CPU 为 `63.61%~63.92%`，Xray 为 `72.38%`。
- 在更接近公网 MTU 的 16 流、`1400B` 报文、500M 测试中，`eBPF SOCKHASH` 将代理进程 CPU 从 `67.66%` 降至 `0.00%`，虚拟机 CPU 从 `156.99%` 降至 `121.33%`，相差 35.66 个百分点。内核 `softirq` 从 `55.66%` 降至 `48.33%`。
- 网卡无硬件 `kTLS` 卸载时，软件 `kTLS TX + splice` 的 CPU 用量为 `18.00%`，比 BoringSSL 的 `12.61%` 多 43%（参见第 7.2 节第 23 项）。

### 7.5 东京三台主机的 1 Gbps 公网测试（MTU 1500）

客户端位于 `Host 1 (aws-tyo, 2C Xeon 8259CL, Linux 6.12, official Xray 26.12.22 / official Mieru client)`。从客户端经公网到受测服务器 `Host 2 (gomami-tyo, 2C AMD EPYC 7K62, Linux 7.1.6, server under test)` 的时延为 2.29 ms。下一跳经公网到实际远端源站 `Host 3 (nobrand-tyo, 1C AMD EPYC 7542, Linux 7.1.9, real remote origin)` 的时延为 1.15 ms。各跳均未使用回环。4 流裸 TCP 吞吐量为 `932~1233 Mbps`。1 Gbps 测试中每个负载使用 4 条并发流，包含对第 7.2 节第 26–30 项的修复。代理和整机 CPU 分别指进程及整台主机的 CPU 用量。

| 协议与场景（1G，公网） | 官方 `Xray 26.12.22` | `kerlico (io_uring)` | `kerlico (epoll)` | 测量对比 |
|---|---|---|---|---|
| **Vision innerTLS 下行** | `941.1M` / 代理 `14.25%` / 整机 `41.63%` / `37.5 MB` | **`949.2M` / 代理 `0.00%~0.13%` / 整机 `36.67%~40.5%` / `7.3 MB`** (`bpf=3`) | **`948.2M` / 代理 `0.00%` / 整机 `36.67%` / `7.0 MB`** (`bpf=3`) | **`epoll` 代理 CPU 降至零, 内存 `5.1×`, 10 轮、40 条流中错误数为 0** |
| **Vision innerTLS 上行** | `943.5M` / 代理 `15.62%` / 整机 `43.98%` / `37.1 MB` | **`985.4M` / 代理 `0.00%~0.13%` / 整机 `26.38%` / `7.4 MB`** (`bpf=3`) | **`984.5M` / 代理 `0.00%` / 整机 `26.88%` / `7.0 MB`** (`bpf=3`) | **整机 CPU `-17.6%`, 内存 `5.0×`** |
| **Vision rawTCP 下行** | `946.9M` / 代理 `33.62%` / 整机 `63.75%` / `37.6 MB` | **`948.0M` / 代理 `16.62%` / 整机 `39.00%` / `9.8 MB`** | **`948.3M` / 代理 `16.62%` / 整机 `38.62%` / `7.9 MB`** | **代理 CPU `2.02×`, 整机 CPU `-24.8%`, 内存 `3.8×`** |
| **Vision rawTCP 上行** | `940.3M` / 代理 `25.13%` / 整机 `58.63%` / `36.7 MB` | **`972.7M` / 代理 `17.25%` / 整机 `45.88%` / `10.1 MB`** | **`955.8M` / 代理 `17.62%` / 整机 `45.49%` / `9.7 MB`** | **吞吐量 `+32M`, 代理 CPU `1.46×`, 整机 `-12.8%`** |
| **XHTTP `stream-one` 下行** | `948.8M` / 代理 `61.94%` / 整机 `89.84%` / `39.4 MB` | **`949.7M` / 代理 `18.12%~20.0%` / 整机 `40.50%~44.0%` / `11.0 MB`** | — | **代理 CPU `3.1×~3.4×`, 整机 CPU `2.0×~2.2×`, 内存 `3.6×`** |
| **XHTTP `stream-one` 上行** | `910.8M` / 代理 `57.99%` / 整机 `99.07%` / `44.6 MB` | **`933.7M` / 代理 `15.22%` / 整机 `43.78%` / `22.6 MB`** | — | **代理 CPU `3.81×`, 整机 `2.26×`, RSS 从 `54.5M` 降至 `22.6M`** |
| **Vision XUDP 上行** | `999.9M` / 代理 `99.59%` / 整机 `135.95%` / `43.2 MB` | **`1000.0M` / 代理 `60.11%` / 整机 `103.03%` / `8.2 MB`** | **`1000.0M` / 代理 `58.62%` / 整机 `102.00%` / `8.0 MB`** | **代理 CPU `1.66×~1.70×`, 整机 `-33%`, 内存 `5.3×`** |
| **Mieru TCP 下行** | — | **`939.1M` / 代理 `15.98%` / 整机 `36.59%` / `9.0 MB`** | `948.4M` / 代理 `17.63%` / 整机 `40.88%` / `8.2 MB` | **与修复前相比，`io_uring` 代理 CPU `-31%`，整机 CPU `-17.2%`，两项均低于 `epoll`** |
| **Mieru TCP 上行** | — | **`953.9M` / 代理 `19.00%` / 整机 `42.00%` / `16.6 MB`** | `958.7M` / 代理 `18.24%` / 整机 `41.26%` / `21.9 MB` | **`io_uring` 稳定在 954 Mbps** |
| **Mieru UDP 下行** | — | **`287.9~394.3M` / `11.9 MB`** (`RcvbufErrors` 下降倍数 `8×`) | `267.6M` / `14.6 MB` (使用 `epoll_pwait2` 更快) | **公网默认设置 `rmem_max=212 KiB` 下的客户端丢包率 `12% -> 1.5%`, 吞吐量 `+54%`** |
| **Mieru UDP 上行** | — | **`698.5~709.9M` / 代理 `47.8%` / `14.2 MB`** | `631.8~741.3M` / 代理 `43.4~45.8%` / `12.4 MB` | **`+67 Mbps`（修复 `fixed_files` 泄漏后）** |

### 7.6 本地协议测量

这些[开发构建](../plans/2026-12-25-protocol-io.md#candidate-build)使用回环或进程内测试。除标明 Linux 的项目外，测试均在 macOS arm64 上运行。macOS 分档测试提供 100、200、500 和 1,000 Mbit/s 的负载。结果无法预测公网吞吐量或 Linux 卸载性能。

| 协议与负载 | 基线 → 候选版本 | 限制 |
|---|---|---|
| Linux x86-64 上的 SOCKS，`550f242` → `b5e6a02`，SDK `d38b510`。单条 IPv4 UDP 流，1,400 B，100 和 200 Mbit/s | 200 Mbit/s 时，每个已交付报文的代理 CPU 时间上行从 25.643 降至 8.207 µs，下行从 8.822 降至 7.868 µs。 | 主测试的 428,568 个数据报全部通过验证，无缺失、重复或乱序。 |
| macOS 上的 SOCKS，`550f242` → `ca2aeeb`。单条 UDP 流，1,400 B，每档 10 s | 上行 CPU 下降 43–52%。在 1 Gbit/s 下，代理 CPU 占单核的比例为 91.00% → 49.87%。 | 500 Mbit/s 下，上行缺包数从 202 升至 824，复测时从 337 升至 1,862。1 Gbit/s 下为 334 → 4,749，反序复测为 149 → 0。 |
| Shadowsocks，基线 `33db23e`。顺序执行 1,000 次 AES-128-GCM UDP 往返，每次 1,200 B | 进程内的 `operator new` 调用次数，经典版为 4,002 → 2,000，SIP022 为 1,002 → 0。 | 预热 16 次后，每隔 150 µs 发出请求。突发流量仍可能触发队列内存分配。 |
| Shadowsocks，`4a33878` → `c88f063`，SDK `a465326`。独立服务端子进程（`Ss2022Inbound` + `Outbound`），4 条流，3.0 s ABBA | TCP 1 Gbit/s 下，SIP022 `1 KiB` 上行 `3.24 → 1.98 ns/B`（系统调用 `478,244 → 303,150` 次），SIP022 `32 KiB` 下行 `1.46 → 1.33 ns/B`，经典版 `32 KiB` 下行 `1.94 → 1.66 ns/B`（系统调用 `45,981 → 34,478` 次）。UDP 500 Mbit/s（`1,000 B`）下，SIP022 AES-128 上行 `6.56 → 3.76 ns/B`（上下文切换 `137,195 → 39,500` 次），SIP022 ChaCha20 上行 `8.71 → 5.19 ns/B`，SIP022 EIH 上行 `7.28 → 4.90 ns/B`，经典版 AES-128 上行 `11.18 → 5.92 ns/B`（用户态 CPU `20.69% → 7.39%`），经典版 ChaCha20 上行 `10.97 → 5.64 ns/B`（用户态 CPU `23.51% → 11.54%`），经典版 AES-128 下行 `7.04 → 6.70 ns/B`（系统调用 `563,323 → 476,823` 次），SIP022 AES-128 下行 `6.17 → 5.90 ns/B`。 | 经典版 UDP 服务端物理内存占用为 `13.96 → 3.81 MiB`（前后比 `3.67×`）。SIP022 `32 KiB` TCP 上行维持在 `1.65 → 1.73 ns/B`（每块 `kevent` 调用次数 `+1`，每条流独占线程数为 `0`）。 |
| AnyTLS，4 条 TCP 流，双向 | 各档负载下，整个进程的 Unix 系统调用减少 21–32%。 | 计数器无法单独统计写入。UDP 没有出现相近的降幅。 |
| Hysteria 2，`65ce4af` → `07ad37d`，SDK `a465326`。独立服务端子进程（`Hy2Inbound` + `Outbound`），4 条流，3.0 s ABBA | TCP 1 Gbit/s 下，上行 `5.91 → 4.20 ns/B`（上下文切换 `95,349 → 14,081` 次），1 KiB 上行 `5.02 → 3.32 ns/B`，下行 `3.05 → 2.69 ns/B`（Salamander 为 `3.27 → 2.75 ns/B`）。UDP 500 Mbit/s（`1,000 B`）下，上行 `8.45 → 4.83 ns/B`（用户态 CPU `12.40% → 5.14%`，Salamander 为 `9.04 → 5.06 ns/B`），下行 `8.84 → 6.21 ns/B`。`100 ms` RTT 1 条流的广域网 TCP 上行为 `21.00 → 336.93 Mbit/s`（`15.70 → 3.17 ns/B`）。 | 各本地负载下服务端物理内存占用降至 `1.90–2.65 MiB`（`100 ms` RTT 时为 `2.73 MiB`）。 |
| WireGuard，基线 `b56095f`。交替加密和解密 1,380 B 与 40 B 报文 | 每包暂存量从 710 降至 20 B。每次迭代 CPU 时间中位数为 1,092 → 1,061 ns。 | 测试共 4 轮，每轮 180,000 次迭代，不含套接字和 IP 协议栈开销。1,228 B 报文的暂存量仍为 1,228 B。 |
| OpenVPN，`99ac528` → `2e1a6e4`。一条 AES-256-GCM 隧道，MTU 1,400，1 Gbit/s | TCP 上行每交付一字节的服务端 CPU 时间在 10 s 测试中上升 5.1%，在 3.5 s 反序复测中下降 11.7%。 | UDP 下行复测时交付速率从 999.99 降至 976.79 Mbit/s。定时读取使每次承载层接收省去一次轮询和 16 KiB 清零。 |

**Linux SOCKS。** 在低负载时，一台共享的双 vCPU 主机一次运行一项低优先级测试。每对构建按照基线、候选、候选、基线的顺序运行，每轮 2 s，另留 60 ms 排空队列。CPU 不计测试驱动。单独的 200 Mbit/s 上行测试测得每包 CPU 时间为 26.946 → 8.036 µs，每窗口代理系统态 CPU 时间为 821,612 → 248,971 µs。主动上下文切换略有增加，未测量唤醒次数。这些速率无法确定饱和吞吐量。

**macOS。** SOCKS、WireGuard、OpenVPN 和 Hysteria 2 UDP 使用 SDK `da1411f`。Hysteria 2 的 QUIC 两端和测试驱动在同一进程中运行，每轮 10 s，使用 BBRv3，不启用 Salamander。UDP 每次突发发送 8 个 1,000 字节的报文，按基线、候选、候选、基线的顺序测试。CPU 计入每接收一字节有效载荷的用户态与系统态时间。

Hysteria 2 保留直接写入 UDP 的路径。另一次使用 SDK `6b9a82a` 的 1 Gbit/s TCP 上行测试将 `lsquic_stream_readf` 和跳过清零的环形缓冲区结合，每个版本运行 5 次，平均 CPU 开销从 8.39 增至 9.03 ns/B（7.6%）。两项改动均未采用。该测试没有区分它们各自的开销。

#### macOS arm64 上的原生隧道中继

独立基准测试驱动对比 SDK `v2.8.0` 和绑定协议栈的中继路径。两组都使用 `89c38a4` 的 OpenVPN 入站。父进程只协商一次 AES-256-GCM，通过一条 TCP 承载连接发送原始内层 IPv4 帧，同时充当源站。4 条并发流提供 1 Gbit/s TCP 负载（下行每个源站每个时钟周期 32 KiB，上行 MSS 为 1,360 B）或 500 Mbit/s UDP 回显负载（1,000 B）。子进程使用 `NativeV4`。较早测量的三项开销依次为 6.67、6.85 和 13.75 ns/B。下表每个箭头都以重新测量的本地结果为对照。

每个方向运行两组 ABBA。每轮预热 200 ms 后测量 3 s，表中给出各顺序下两对数据的中位数。上下文切换统计覆盖整个 3 s 窗口。排空队列后，父进程按流检查 SHA-256。子进程在关停后核对文件描述符数量。全部 24 个窗口均通过检查。

| 流量 | 顺序 | ns/B | Unix 调用次数/MiB | 上下文切换次数 | 物理内存 MiB | 线程数 | Mbit/s |
|---|---|---|---|---|---|---|---|
| TCP 下行 | AB | 6.048 → 4.111 | 1989.7 → 1576.9 | 240728 → 144554 | 2.852 → 1.696 | 11 → 4 | 999.1 → 999.0 |
| TCP 下行 | BA | 5.935 → 4.483 | 2347.5 → 1594.5 | 292604 → 143800 | 2.891 → 2.328 | 11 → 4 | 998.4 → 999.7 |
| TCP 上行 | AB | 6.873 → 3.430 | 2261.1 → 1635.0 | 240312 → 34736 | 2.328 → 1.250 | 11 → 4 | 999.5 → 1002.5 |
| TCP 上行 | BA | 7.433 → 3.678 | 2325.8 → 1633.6 | 250116 → 39070 | 2.391 → 1.242 | 11 → 4 | 999.7 → 999.1 |
| UDP 回显 | AB | 13.575 → 7.162 | 5191.7 → 3663.6 | 275269 → 61777 | 1.641 → 1.321 | 11 → 4 | 499.5 → 500.6 |
| UDP 回显 | BA | 13.188 → 7.202 | 5234.5 → 3655.5 | 273584 → 60205 | 1.641 → 1.328 | 11 → 4 | 499.6 → 499.9 |

将 4 个源站错峰运行会减轻承载连接争用，对照组也受影响。报文内存池和首个中继方案均未同时通过两种测试顺序。在源站同步运行时，分散读取减少了 CPU 用量，但下行 AB 顺序的物理内存占用从 2.11 增至 2.35 MiB。每次发送一个独立持有的报文可以通过性能检查。回调关闭测试发现工作线程被过早释放。表中使用修正了工作线程生命周期和 UDP 描述符发布顺序的中继，与同一发行版对照。测量针对共享协议栈，协议的承载层回调保持不变。

#### macOS arm64 上的 SOCKS5、AnyTLS、WireGuard 和 OpenVPN

独立服务端子进程使用 SDK 构建 `293f548` / `7680b6c`，运行 `2x ABBA`（预热 `0.2 s`，测量 `3.0 s`，编译参数 `-O3 -UNDEBUG`）。4 个协议都通过了独立 `release`、`leaks`（`0` 泄漏）、`ASan+UBSan`、`TSan` 以及 Linux `aarch64`/`x86_64` 交叉构建检查。负载及构建标签用于标识受测版本。

| 协议与负载 | 基线 → 最终版本（`ns/B`，AB / BA） | 系统调用（`/MiB`） | 线程数 | 物理内存 MiB | 采用的技术 |
|---|---|---:|---:|---:|---|
| SOCKS5 TCP `32 KiB` 下行 (`W1a`, `f510774`) | `0.557 / 0.585 → 0.389 / 0.417` | — | `10 → 3` | `1.65 → 1.09` | 共享的 `SocksRelayReactor` 接管 TCP（macOS 上用 `ev.data`，Linux 上用 `SOCKHASH` 或管道 splice）。 |
| SOCKS5 TCP `1 KiB` 上行 (`W1b`, `f510774`) | `2.469 / 2.341 → 2.291 / 1.653` | — | `10 → 3` | `1.65 → 1.09` | 同一事件循环，每个分块省去一次 `Outbound::wait_fd_readable`。 |
| SOCKS5 UDP `1,000 B` 回显 (`W2`, `r2 → r2b`, `84168b7`) | `10.81 / 11.23 → 10.84 / 10.46` (对比 `20.79` `v1.0.0` 基线) | `5,231/5,284 → 5,338/5,295` | `8.0/9.0 → 5.0/4.5` (`26` `v1.0.0`) | `1.28/1.33 → 1.40/1.30` | 统一 UDP ASSOCIATE 事件循环分片，配合 `4 MiB` 缓冲区、4 项 MRU 和零分配的 `SocksUdpLandingStream`。测试未采用 `HandshakeWorkerPool`（线程 `+1`，内存 `+24–32 KiB`）。 |
| AnyTLS TLS 1.3 TCP 下行 (`W1a`, `r2` 对比 `base`) | `1.68 / 1.85 → 1.11 / 0.81` | — | `19 → 4` | `2.47/2.67 → 1.56/1.53` | `AnyTlsRelayReactor`、合并写入和直接使用 TLS 1.3 `EVP_AEAD_CTX`（4 记录 `seal_scatter`、原地 `open_gather`、用 `SSL_write(ssl, nullptr, 0)` 刷出票据）。 |
| AnyTLS TLS 1.3 TCP 上行 (`W1b`, `r4` 对比 `base`) | `2.02 / 1.50 → 0.79 / 0.91` | `208/200 → 149/142` | `19 → 4` | `3.95/4.06 → 1.47/1.47` | 省去 `BIO_s_mem` 的 5 次复制，用户态 CPU 为 `user 10.28/7.26% → 2.52/3.10%`。 |
| AnyTLS ShadowTLS v3 下行 (`W2`, `r3`/`r4` 对比 `base`) | `2.08 / 1.94 → 0.93 / 0.98` | `238/238 → 72.9/73.2` | `11 → 4` | `1.70/1.57 → 1.12/1.12` | 按 `16,373 B` 精确切分 `CmdPsh`（无 `4 B` 溢出）、4 记录 `sendmsg`、使用 POD `SHA_CTX` 的 `HmacSha1`，以及按需从 `16 → 64 KiB` 扩容的接收缓冲区。 |
| AnyTLS UoT v2 UDP 回显 (`W3`, `r4` 对比 `base`) | `12.14 / 12.11 → 4.40 / 4.59` | `5,055/5,051 → 2,880–2,920` | `11 → 4` | `1.76/1.87 → 1.53/1.65` | 零复制 `UotPackets`、按原子代次缓存的 `uot_connect_leg`、`FlatHashMap` 与 MRU、ChaCha20 随机数生成器、缓存落地端 `SSL_CTX`。 |
| WireGuard 空闲 (`1.0 s`, `0` 条流, `r4`) | `38 → 0` 次系统调用/s (`csw 39 → 0`) | — | `2` | `0.92 → 0.88` (`-49 KiB`) | 空闲时动态改用 `::poll(-1)`（`zero_idle_syscalls: true`）。 |
| WireGuard TCP 下行 (`W1a`, `r4` 对比 `base`) | `8.91 / 8.98 → 8.78 / 8.70` | `2,422/2,421 → 2,034/2,042` | `4` | `1.92/1.42 → 1.44/1.45` | 类型 4 使用免加锁的 `PeerSnapshot`、`AtomicEndpoint` 顺序锁、分缓存行存放的 `send_counter`/`ReplayWindow`、2 个 IOV 的 `sealv`（`> 128 B`）以及 `#ifdef __linux__` 下的 `TxBatch`。上下文切换为 `csw 147k/148k → 81k`。 |
| WireGuard TCP 上行 (`W1b`, `r4` 对比 `base`) | `5.015 / 5.009 → 5.004 / 5.065` | `~2,373` 下限 | `4` | `1.08/1.09 → 1.04/1.03` | `user 16.51/16.50% → 16.16/16.13%`。接收端使用按 MTU 调整大小的 `AlignedRawBuf`，每批取一次时间戳。 |
| WireGuard UDP 回显 (`W2`, `r4` 对比 `base`) | `10.48 / 10.48 → 9.92 / 9.92` | `4,941/4,949 → 4,641/4,637` | `4` | `1.12/1.10 → 1.08/1.08` | 通过（CPU `-5.4%`，上下文切换 `-40%`，`79k/80k → 48k/49k`）。 |
| OpenVPN TCP 下行 (`W1a`, `rank3` 对比 `base`) | `4.01 / 3.98 → 3.58 / 3.75` | `1,553/1,563 → 1,075/1,066` | `4` | `1.79/1.82 → 1.75/1.90` | 使用 `seal_scatter` 分离 `26 B` 的 `DataV2` 前缀，内嵌 `alignas(64)` 分离收发状态，上下文切换为 `csw 142k/143k → 66k/64k`。 |
| OpenVPN TCP 上行 (`W1b`, `rank3` 对比 `base`) | `2.81 / 2.86 → 1.85 / 1.83` | `1,638/1,638 → 899/899` | `4` | `1.31/1.31 → 1.31/1.30` | 通过（CPU `-35%`，系统调用 `-45%`，`sys 28.6/29.0% → 17.2/17.1%`）。采用 `32,768 B` 的 2 页接收缓冲区和 `SmallVec`、`ReplyBatch`、`sendmsg`。 |
| OpenVPN UDP 回显 (`W2`, `rank3` 对比 `base`) | `6.61 / 6.17 → 5.85 / 5.81` | `3,729/3,726 → 3,559/3,559` | `4` | `1.41/1.38 → 1.40/1.34` | 通过（上下文切换 `-28%`，`54.7k/54.5k → 39.2k/39.4k`）。使用 `FlatHashMap` 索引 CN/SHA-256，并为 `/24` 地址池使用 `uint64_t[4]` 位图。 |

#### macOS arm64 上的 VLESS Encryption（`mlkem768x25519plus`）

独立回环测试在 `nice -n 15` 下运行 `2x ABBA`。4 条并发流合计提供 `1,000 Mbit/s` 负载，每轮预热 `0.2 s`，测量窗口为 `3.0 s`。两台服务器均使用 ML-KEM-768 `0rtt` 配置，由官方 `Xray 26.12.22 (go1.27.5 darwin/arm64)` 客户端驱动，配置 `freedom` 和 `firewall: allow`。使用 `proc_pid_rusage` 和 `proc_pidinfo` 按服务端 PID 采样。取两组 `ABBA` 中每台服务器 4 次运行的中位数。

macOS arm64 路径不含 Linux `io_uring` 的 `PBUF_RING` 或 eBPF `SOCKHASH`。Xray 与 `kerlico-vless-server` 的开销之比为总 CPU `1.65x–3.14x`（Vision `innerTLS` 的 `user` CPU 最高为 `9.8x`），每 MiB 的 Unix 系统调用 `2.8x–4.7x`，上下文切换 `3.1x–4.8x`，物理内存占用 `3.81x–5.10x`。

| 负载 (`1,000 Mbit/s`, 4 条流) | 官方 `Xray 26.12.22` (`ns/B`, `u+s=total%`, `sc/M`, `csw`, `t`, `MiB`) | `kerlico-vless-server` (`ns/B`, `u+s=total%`, `sc/M`, `csw`, `t`, `MiB`) | CPU / 内存比值 |
|---|---|---|---:|
| `native`, `flow=""` 下行 | `2.826` (`12.1u+23.1s=35.3%`, `404.5`, `58,850`, `13`, `15.71`) | `1.341` (`5.0u+11.4s=16.8%`, `94.0`, `13,302`, `18`, `3.08`) | `2.11x` / `5.10x` |
| `native`, `flow=""` 上行 | `3.070` (`11.7u+26.4s=38.4%`, `601.0`, `54,406`, `14`, `14.66`) | `1.768` (`6.2u+15.9s=22.1%`, `180.4`, `17,833`, `18`, `3.56`) | `1.74x` / `4.12x` |
| `random`, `flow=""` 下行 | `2.790` (`11.2u+23.7s=34.9%`, `443.6`, `62,166`, `14`, `15.46`) | `1.374` (`4.8u+12.4s=17.2%`, `94.6`, `13,024`, `18`, `3.08`) | `2.03x` / `5.01x` |
| `random`, `flow=""` 上行 | `3.149` (`12.1u+27.3s=39.4%`, `604.3`, `54,894`, `12`, `14.73`) | `1.906` (`5.9u+17.9s=23.8%`, `215.9`, `19,101`, `18`, `3.87`) | `1.65x` / `3.81x` |
| `native` + Vision (`innerTLS`) 下行 | `2.232` (`6.3u+21.6s=27.9%`, `351.1`, `58,525`, `14`, `15.14`) | `1.062` (`0.7u+12.6s=13.3%`, `137.6`, `12,796`, `10`, `3.18`) | `2.10x` / `4.76x` |
| `native` + Vision (`innerTLS`) 上行 | `2.155` (`6.0u+21.0s=26.9%`, `350.7`, `56,226`, `14`, `15.34`) | `1.147` (`0.8u+13.5s=14.3%`, `156.6`, `13,660`, `10`, `3.08`) | `1.88x` / `4.98x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) 下行 | `2.177` (`5.9u+21.0s=27.0%`, `415.9`, `53,191`, `14`, `15.35`) | `0.693` (`0.6u+8.1s=8.6%`, `112.7`, `10,434`, `10`, `3.44`) | `3.14x` / `4.46x` |
| `random` + Vision (`innerTLS`, `XorHeadersOnly`) 上行 | `1.103` (`2.7u+11.0s=13.8%`, `358.9`, `26,102`, `12`, `14.71`) | `0.540` (`0.4u+6.3s=6.7%`, `91.8`, `8,461`, `10`, `3.60`) | `2.04x` / `4.09x` |

### 7.7 原生 UDP 接收超时

入站端拒绝接管套接字时，出站读取线程等到首个回复就绪才分配 128 KiB 缓冲区，随后一次性设置 100 ms 接收超时。每次超时都检查取消状态和 300 s 空闲时限。如果套接字拒绝该选项、无法读取文件状态标志，或交接被拒后套接字仍为非阻塞模式，读取线程继续轮询。流接口保留零值表示输入结束。读取线程丢弃空回复，不重置空闲时限，并在关闭时停止。已接管的套接字和落地连接不经过这条路径。

测试环境为 macOS arm64、AppleClang 21 和 `-O3`。独立的 IPv4 回环发送端按节奏突发发送，每次 6 个 1,400 字节的数据报。测试入站端拒绝接管，检查顺序与内容，并在 220 ms 暂停后等待最后一个 1 字节回复。初次与 `863d421` 对比时，进程内每个已交付数据报的 Unix 系统调用次数从约两次降至一次。强制超时设置失败后，调用次数恢复到两次，100 Mbit/s 下 17,857 个报文全部交付。

| 发送负载 Mbit/s | 每个构建的运行次数 | 每个已交付报文的平均代理 CPU 时间 µs，优化前 → 优化后 | 缺包数，优化前 → 优化后 |
|---:|---:|---:|---:|
| 100 | 4 | 4.160 → 3.201 | 0 → 0 |
| 200 | 4 | 3.772 → 3.346 | 0 → 0 |
| 500 | 8 | 2.516 → 2.081 | 0 → 993 |
| 1,000 | 2 | 1.959 → 1.521 | 0 → 0 |

每次比较都按相反顺序运行两个构建各两次，每轮 2 或 3 s。全部 993 个丢包均出现在同一轮 500 Mbit/s 测试中。在该速率下，每个构建另加的 4 轮测试均完整交付。这些结果反映本地负载下的 CPU 开销，无法证明丢包率或饱和吞吐量有变化。

包含描述符标志检查和空数据报处理的复测按基线、候选、候选、基线顺序运行，每轮 2 s，全部四档速率都完整交付。每包 Unix 系统调用仍从约两次降至一次。此次复测中，100 Mbit/s 下每包平均 CPU 时间从 5.13 增至 6.20 µs。200、500 和 1,000 Mbit/s 下则分别从 5.13 降至 4.10、从 2.07 降至 1.67、从 2.02 降至 1.50 µs。低负载下的 CPU 测量结果在不同轮次间有波动。

### 7.8 基于半字节拆分 SIMD 的 `GF(2^8)` Cauchy 系统纠删码

实现见 `protocols/nitrogen/src/reliability.hpp` 和 `protocols/nitrogen/src/reliability.cpp`。

1. **立即发送与虚拟填充。** 启用纠删码的对等链路发送数据报文时不会等待凑齐 $K$ 个分片。每个 IP 报文 `pkt_i` 到达后立即以 `0x43 REL_DATA` 发出，线上无需为纠删码填充（发送端合组等待 `0 us`）。同时，发送端以虚拟分片 `[be64(seq_i) || be16(len_i) || pkt_i || 0..0]` 原地更新 $M \in [1, 4]$ 个校验累加器。`GF(2^8)` 中 `0 * c = 0`，因此尾部的虚拟零值无需用 `memset` 填充缓冲区，也不占用数据帧的额外字节。只有 `0x44 REL_PARITY` 携带 `10 + max_ip_len` 字节，在收到分片 $K - 1$ 或未满组达到 `flushMs`（`2 ms`）时立即发出。虚拟前缀中包含 `be64(seq_i)`，因此 `1+1` 复制的交互报文（`<= smallPacketBytes`）可穿插在尚未结束的 FEC 突发流中，数据分片序号无需连续。
2. **半字节拆分 SIMD 与 Cauchy 求解器。** `vqtbl1q_u8` / `_mm_shuffle_epi8` 使用两张预先计算、常驻 L1 的 `256 x 16` 字节表（`mul_lo[c][x] = c * x` 和 `mul_hi[c][x] = c * (x << 4)`，共 `8 KiB`），使 `dst[n] ^= c * src[n]` 每处理 16 字节只需两次 16 路 SIMD 寄存器查表和两次异或。ARM64 NEON 路径展开 2 次，每次迭代处理 32 B。接收端恢复 $r \le 4$ 个擦除分片时，直接从 $r$ 个校验缓冲区扣除已知分片的贡献，只对 $r \times r$ 的 Cauchy 子矩阵（$C_{j, i} = (j \oplus (M + i))^{-1}$）在栈上用 Gauss-Jordan 消元法求逆（`aug[4][8]`，`0` 次堆分配）。`65,536` 位（`8 KiB`）滑动位图和 `2,048` 槽的 `ReorderPlayoutRing` 默认以 `0 us` 等待交付有序报文，将缺口恢复时间限制在 `windowMs`（默认 `5 ms`）内。

### 7.9 绕过 TUN 的 BGP 端口转发与支持 SACK 的 `8 MiB` 用户态 TCP

实现见 `sdk/kerlico/server/port_forward.cpp`、`sdk/kerlico/bgp/overlay.cpp`、`sdk/kerlico/ip_stack/tcp.cpp`、`sdk/kerlico/ip_stack/tcp_receive.cpp`。

1. **入口节点转发时绕过 `kerlico0` 的 `TUN` 接口。** 外部端口转发器访问远端 BGP IP 时，先写入内核 TCP/UDP 套接字，经主机路由表和 `/dev/net/tun` 再回到 `kerlico-server`。在 `1360 B` MTU 下，每 `1 Gbps` 的 `read(tun_fd)` 约产生 90,000 次系统调用/s。`PortForwardManager` 在单个 `kqueue`/`epoll` 事件循环上绑定最多 `16,384` 个主机 TCP 和 UDP 套接字，自动提高 `RLIMIT_NOFILE` 软上限。已接受的 TCP 套接字直接交给 `IpStackRelayReactor`（每条连接 `0` 个专用线程），UDP 回程流量经 `TunnelStream::set_datagram_sink` 交付（每个会话 `0` 个专用线程）。出站 IP 报文在用户态直接进入 `FibRouter`。`UserSpaceStack::consume_if_tracked` 在 `tun_->write_to_host` 前截获 5 元组匹配的回程报文，不影响其他 `TUN` 流量。
2. **`8 MiB` RFC 7323 窗口缩放（`WS = 7`）与 RFC 2018 SACK。** 在带宽时延积较大的跨境 BGP 路径（RTT `150..250 ms`）上，`256 KiB` TCP 窗口将单流吞吐量限制在 `8..13 Mbps`，只靠 RTO 定时器恢复时，单个报文段丢失也会导致窗口停滞。`UserSpaceStack::TcpConn` 协商 `WS = 7`（`kMaxRcvBuffer = kMaxSndBuffer = 8 MiB`，事件循环单次读取 `256 KiB`，`SmallVec<PendingSegment, 256>`），同时协商 RFC 2018 `SACK-Permitted`（`Kind 4`）和最多 3 个 `SACK` 块。只有因乱序产生的重复 ACK 才发送 `Kind 5`，普通数据段保持 `0` 字节选项。`3x DupACK` 或 SACK 缺口可立即触发快速重传，部分 ACK 采用 NewReno 恢复，无需等 `tick()` 中的 RTO 到期。

### 7.10 会话密钥驱动的 `15-to-17` SWAR 与 NEON `vqtbl4q_u8`/`vbslq_u8` 编码及 `16 KiB` 合批

实现见 `protocols/nitrogen/src/low_entropy.cpp`、`protocols/nitrogen/src/carrier.cpp` 和 `protocols/nitrogen/src/session.cpp`。

1. **覆盖全部 256 个字节值的无分支 `15-to-17` SWAR 与 NEON `vqtbl4q_u8`/`vbslq_u8` 编码。** 固定字母表的 `7-to-8` 编码会让流的字节直方图中始终缺少 128 个字节值，且帧长总是 `8` 字节的整数倍。Nitrogen 将 `(3 + plain_len + 16)` 对齐到 `15` 字节（帧体增加 `13.33%`）。前 14 字节（`2 x 56` 位）通过 3 级 64 位 SWAR 拆分和 ARM64 NEON 的两次 64 字节 `vqtbl4q_u8` 查表映射到经 ChaCha20 置换的 128 符号字母表。字母表由低汉明重量字节和可打印 ASCII 字符组成，平均置位数为 `[3.27, 3.32]`。第 15 个密文字节通过三条寄存器指令（一次 `vextq_u8` 和两次 `vbslq_u8`）直接插入由 ChaCha20 和帧序号共同确定的位置 `p in 0..16`。解码时，一次 `vbslq_u8` 混合提取全部 16 个低熵通道，再经四组分区 `vqtbl4q_u8` 查表和 `vminvq_u8` 在寄存器内验证、转换全部 256 个字节值。
2. **`16 KiB` 合批和以 1 字节为步长的后缀。** `NitrogenPeerLink::run_slot_tx` 对队列中的单个报文采用 `0 us` 的合批等待时间。每次 `AES-256-GCM` 或 `ChaCha20-Poly1305` 加密最多合并 `32` 条就绪记录（明文 `<= 16,436` B）。经 ChaCha20 掩码处理的 24 位报头同时携带 `plain_len` 和未编码的可打印 ASCII 后缀长度（直连默认为 `0..33` B）。握手带 `36..99` B 已认证后缀和 12 字节可打印前导，拆为 2..3 次 TCP 写入，无需按 8 字节对齐。这样可分散内层 `1,360` B MTU 附近的帧长分布，并覆盖 mod-8/mod-17 的不同余数。

`16,436` B 上限（`16,436 + 19 = 15 * 1,097`）恰好填满 `1,097` 个编码组而不浪费填充字节，`0..33` B 后缀范围（`34 = 2 * 17` 个取值）让满载批次均匀覆盖全部 `mod 17` 余数。

### 7.11 16 路多比特 LPM FIB、`PeerLinkTxWave` 波次合批、Flowlet 选路与 AVX2 载体编解码

实现见 `sdk/kerlico/bgp/fib.cpp`、`sdk/kerlico/bgp/tun.cpp`、`protocols/nitrogen/src/session.cpp`、`protocols/nitrogen/src/flow.cpp` 和 `protocols/nitrogen/src/low_entropy.cpp`。

1. **16 路（4 比特半字节步长）LPM FIB 与 `TUN` / 中转波次合批移交。** `FibRouter` 使用与插入顺序无关的 16 路前缀树保存路由（每节点 `144 B`，IPv4 查找最多 `8` 次访存，IPv6 最多 `32` 次，`uint8_t match_plen` 覆盖 `/0../128`）。`PosixOsTunDevice::rx_loop`（`SIOCSIFTXQLEN = 8192`）与 `NitrogenPeerLink::run_slot_rx` 将每次最多 `32` 个报文的连续读取置于 `PeerLinkTxWave` 作用域内：逐包 `memcpy` 与记录封装在 `tx_mu` 锁外的线程局部 `TxWaveContext` 中完成，整批报文仅通过一次加锁和一次 `notify_all()` 发布到槽位队列；`take_next_multi` 每次 TCP 写入合并最多 4 个已封装帧（`<= 64 KiB`）供内核 TSO 分段，配合 `100 ms` `SO_RCVTIMEO` 阻塞读取省去空读时的额外 `recv`/`poll` 系统调用。
2. **非拥塞优先槽位排序、`250 ms` Flowlet 选路与运行时分派的 x86_64 AVX2 编解码。** `FlowScheduler` 将非拥塞数据槽位（`queued_bytes < 512 KiB` 且最近一次写耗时 `< 25 ms`）排在拥塞槽位之前，并在五元组空闲满 `250 ms` 后重新选槽，使突发流在避免包列乱序的前提下迁离受阻的 TCP 载体。在 `CPUID` 与 `XGETBV` 均确认支持 AVX2 的 x86_64 主机上，`low_entropy.cpp` 单次 `_mm256_shuffle_epi8` 并行编解码两组 `15-to-17` 数据（`30 -> 34 B`），`reliability.cpp` 以每次迭代 `32 B` 累加 `GF(2^8)` Cauchy 校验分片。

在三条海外公网 BGP 组网路径（`kerlico0` `MTU 1360`、公网 `MTU 1500`、4 条 TCP 数据槽位、Linux `bbr + fq`、10 s `iperf3`）上，保持相同主机与内核 `sysctl` 参数，对 `nitrogen v2.2.1` 与启用波次合批及 16 路 FIB 的构建进行了 A/B 测试：

| 海外路径与 RTT | 负载 | 基线（`v2.2.1`） | 优化后（`PeerLinkTxWave` + 16 路 FIB + Flowlet） | 变化 |
|---|---|---|---|---|
| `rfc-hk -> aws-tyo`（RTT `~49 ms`） | `P=1` TCP | `799.2 Mbit/s` | `970.5 Mbit/s` | `+21.4%`（首秒爬坡 `+90.1%`，发送端 CPU `-17%`） |
| `rfc-hk -> aws-tyo`（RTT `~49 ms`） | `P=4` TCP | `1,059.7 Mbit/s`（`TUN` 丢包 `+11,164`） | `1,429.8 Mbit/s`（`TUN` 丢包 `0`） | `+34.9%`，`rx_loop` CPU `-22%`，`lowEntropy=true` AVX2 达 `968 Mbit/s` |
| `bwg-lax -> contabo-fr`（RTT `~142 ms`） | `P=4` TCP | `TUN` 丢包 `+3,491` | `TUN` 丢包 `0` | 首秒爬坡 `+50%`，进程 CPU `-27.6%` |
| `bwg-lax -> contabo-fr -> rfc-hk`（两跳中转，RTT `~340 ms`） | `P=1` / `P=4` TCP | `15.2` / `46.1 Mbit/s` | `32.4` / `95.7 Mbit/s` | `2.13x`（`P=1`）/ `2.08x`（`P=4`） |

### 7.12 长距离 TCP 组网加速：Jumbo MTU、路由 `initcwnd`、`16 MiB` 中转 Split-TCP PEP、CoDel AQM 与 `O(1)` 跨槽 FEC

实现见 `sdk/kerlico/bgp/transit_pep.cpp`、`sdk/kerlico/bgp/route_sync.cpp`、`sdk/kerlico/bgp/fib.cpp`、`sdk/kerlico/ip_stack/tcp.hpp`、`protocols/nitrogen/src/slot_stream.hpp`、`protocols/nitrogen/src/reliability.cpp` 和 `protocols/nitrogen/src/session.cpp`。

1. **大帧覆盖 MTU（`4000..9000 B`）与 Netlink `RTA_METRICS`（`initcwnd` / `initrwnd`）。** Nitrogen 承载在支持内核 TSO/GSO 分段的 TCP 字节流之上，内层 TUN MTU 不受公网 `1500 B` MTU 限制。将 `kerlico0` MTU 提升至 `4000 B`（`MSS 3948 B`）使内层 `IW10` 扩大 3 倍，TUN 系统调用与反向 ACK 数量降至 1/3；`FibRouter::forward_internal` 的中转栈缓冲与 `SlotStream` 内存池回收上限均提升至 `9,216 B`，保证 Jumbo 帧热路径零堆分配。`KernelRouteSync` 通过嵌套 `RTA_METRICS` 为 Linux 覆盖网络路由写入 `RTAX_INITCWND` / `RTAX_INITRWND`。
2. **无线程透明中转 Split-TCP PEP（`16 MiB`、`WS = 8`）。** 在跨洋多跳中转路径（RTT `~340 ms`）上，`TransitTcpPep` 将对等链路间的中转 TCP 流拆分为两个独立的 `16 MiB`（`WS = 8`、RFC 2018 SACK）用户态 TCP 半程，通过非阻塞回调（`try_read_nonblock` / `try_write_nonblock`）在 `PeerLinkTxWave` 作用域内零线程桥接；客户端 `SYN-ACK` 延迟至真实目的端建连成功后再回复，端口拒绝时透传 `RST`。
3. **CoDel 常驻队列 AQM 与无锁 `O(1)` 跨槽 FEC。** `SlotStream` 记录报文驻留时长，仅在队列深度持续 `>= 1.5 MiB` 且驻留 `>= 250 ms` 满 `300 ms` 时按 CoDel 间隔丢弃单个报文，在抑制常驻膨胀的同时避免在 `200 ms` 跨洋 TCP 重传期间误丢包。可靠性引擎将 `windowMs` 扩展至 `1..200 ms`、`flushMs` 扩展至 `1..50 ms`，将重排环扩至 `8,192` 槽并按最大序号剪枝扫描，以 `O(1)` `1,024` 组直接索引环替换线性查找，并通过无锁 `FastSlotTable` 与 `PeerLinkTxWave` 批处理分片入队。

在 `bwg-lax <-> contabo-fr <-> rfc-hk` 跨洋链路上的隔离 A/B 实测（8 s TCP，Linux `bbr + fq`）：

| 跨洋路径 | 负载 | 基线（`MTU 1360`、`streams 4`、无 PEP） | 优化后（`MTU 4000`、`initcwnd 32`、`streams 8`、Split-TCP PEP） | 变化 |
|---|---|---|---|---|
| `bwg-lax -> contabo-fr`（`~145 ms`） | `P=1` / `P=4` | `123.2` / `369.9 Mbit/s`（首秒 `6.3` / `25.2`） | `192.4–235.3` / `350.9–382.4 Mbit/s`（首秒 `14.7` / `51.4`） | 单流 `+56..91%`，首秒爬坡 `2.0–2.3x` |
| `rfc-hk -> contabo-fr`（`~240 ms`） | `P=1` / `P=4` | `138.4` / `297.8 Mbit/s`（首秒 `1.0` / `7.3`，RTT `627 ms`） | `145.9` / `325.2 Mbit/s`（首秒 `10.5` / `37.7`，RTT `254 ms`） | 4 流 `+9.2%`（超过 4 流裸公网 `304 Mbit/s`），首秒爬坡 `5.2–10.5x`，RTT `-59%` |
| `bwg-lax -> contabo-fr -> rfc-hk`（两跳） | `P=1` / `P=4` | `45.9` / `181.8 Mbit/s`（首秒 `1.0` / `4.2`，RTT `451 / 761 ms`） | `128.6` / `196.5–218.5 Mbit/s`（首秒 `14.7` / `64.0`，RTT `150 / 172 ms`） | 单流 `2.80x`，首秒爬坡 `14.7–15.2x`，RTT `-67..-77%` |
| `rfc-hk -> contabo-fr -> bwg-lax`（两跳） | `P=1` / `P=4` | `85.0` / `110.2 Mbit/s`（首秒 `1.0` / `4.2`，RTT `396 / 1257 ms`） | `173.5` / `184.1–266.2 Mbit/s`（首秒 `11.5` / `76.5`，RTT `255 / 223 ms`） | 单流 `2.04x`（达单跳裸公网 `176.9 Mbit/s` 的 `98%`），4 流 `1.67–2.42x`，首秒爬坡 `11.5–18.2x` |

### 7.13 WireGuard UDP `PeerLink`、`O(1)` 乱序重组与 BBR 平滑限速 `TransitTcpPep`

实现见 `protocols/wireguard/src/peer_link.cpp`、`protocols/wireguard/src/udp_io.cpp`、`sdk/kerlico/ip_stack/tcp.cpp`、`sdk/kerlico/ip_stack/tcp_receive.cpp` 和 `sdk/kerlico/bgp/transit_pep.cpp`。

1. **标准 WireGuard UDP `PeerLink`（`recvmmsg` / `sendmmsg`、`16 MiB` 套接字缓冲）。** `WgPeerLink` 直接以标准类型 4 `Noise_IKpsk2` 传输数据报承载 L3 覆盖网络报文（`16 MiB` UDP 缓冲、每波 `64` 包 `recvmmsg`、`PeerLinkTxWave` 驱动的 `64 KiB` `TxBatch` `sendmmsg` 批量发送与锁外 AEAD 加密），带内 BGP 通道运行在隧道内链路本地 TCP 会话（`169.254.254.{1,2}:179`）上，常规换钥不引起 BGP 震荡。
2. **`O(1)` 均摊乱序尾追加（`8 MiB` 上限）与 `UserSpaceStack` BBR 平滑限速。** 在有随机丢包的公网 UDP 链路上，单个丢包会形成数 MiB 的连续乱序窗口。将 `insert_ooo_locked` 的全缓冲重分配改为 `O(1)` 均摊尾追加，并将 `kMaxOooBytes` 扩至 `8 MiB`（`kMaxOooSegments = 512`），消除接收线程的二次方拷贝阻塞。在 `TransitTcpPep` 上启用 `UserSpaceStack::set_congestion_control(true)`，提供交付速率估算、RFC 6675 SACK `pipe` 扣减与令牌桶平滑发包（活跃期 `2 ms` 调度周期）。

在 `bwg-lax <-> contabo-fr <-> rfc-hk` 上的跨洋 WireGuard UDP 隔离实测（`MTU 1420`、`initcwnd 32`、8 s TCP、Linux `bbr + fq`，170 万包 `txQdrops = 0`）：

| 跨洋路径 | 负载 | 裸公网 | Nitrogen TCP `v2.2.3`（`MTU 4000`、`streams 8`、PEP） | WireGuard UDP `PeerLink`（`MTU 1420`、无 PEP） |
|---|---|---|---|---|
| `bwg-lax -> contabo-fr`（`~163 ms`） | `P=1` / `P=4` | `325.2` / `413.0 Mbit/s` | `201.6` / `371.8 Mbit/s`（RTT `707 / 295 ms`） | `268.8` / `374.4 Mbit/s`（首秒 `22.0` / `88.1`，RTT `163 / 205 ms`） |
| `contabo-fr -> bwg-lax`（`~165 ms`） | `P=1` / `P=4` | — | `~288` / `404 Mbit/s` | `374.5` / `390.7 Mbit/s`（单流 `0` 重传，RTT `165 ms`） |
| `rfc-hk -> contabo-fr`（`~251 ms`） | `P=1` / `P=4` | `176.9` / `304.1 Mbit/s` | `145.9` / `337.4 Mbit/s`（RTT `254 / 572 ms`） | `211.9` / `319.3 Mbit/s`（RTT `251 / 258 ms`） |
| `contabo-fr -> rfc-hk`（`~252 ms`） | `P=1` / `P=4` | — | `~142` / `302 Mbit/s` | `151.4` / `197.8 Mbit/s`（单流 `0` 重传，4 流受轻度运营商 UDP 限速） |

### 7.14 独立实现的 Fake-TCP WireGuard 与混合传输核心转换

实现见 `protocols/wireguard/src/faketcp.cpp`、`protocols/wireguard/src/peer_link.cpp`、`sdk/kerlico/bgp/fib.cpp`、`sdk/kerlico/bgp/transit_pep.cpp` 和 `sdk/kerlico/ip_stack/tcp.cpp`。

1. **零拷贝 Linux `SOCK_RAW(IPPROTO_TCP)` Fake-TCP 载体（`transport: "faketcp"`）。** `WgPeerLink` 在完成模拟 `SYN` / `SYN|ACK` / `ACK` 三次握手（`MSS`、`WS = 12`、`SACK-Permitted`，`dial` 模式使用随机临时源端口）后，将 WireGuard 类型 1–4 数据报封装为 RFC 9293 TCP 报文（`PSH|ACK` 以触发 Linux 网卡 GRO 逐包冲刷防止合包、动态缩放接收窗口与周期性纯 `ACK` 窗口更新），具备无锁单调 `seq`/`ack` 推进、经典 cBPF `SO_ATTACH_FILTER` 端口隔离、零外层 TCP 重传以及 `PeerLinkTxWave` 原地 `sendmmsg(32)` 批量封装。基于标准用户态 `SOCK_RAW` 可直接运行在 Linux `5.14` 至 `7.1` 内核上而无需 DKMS 或 eBPF，配合 `nftables` `priority raw` 的 `notrack` 与出站内核 `RST` 丢弃规则消除 `nf_conntrack` 开销与乱序误判。
2. **混合传输边界转换（Fake-TCP/UDP WireGuard ↔ Nitrogen TCP）。** `FibRouter` 在转发路径上对 TCP `SYN` 与 `SYN|ACK` 报文的 MSS 选项执行原地裁剪（按 RFC 1624 增量更新校验和）以匹配出接口 MTU（IPv4 `1408 B` / IPv6 `1388 B` Fake-TCP 与 `4000 B` Nitrogen TCP），彻底消除 PMTUD 黑洞。`TransitTcpPep` 支持 `onlyOnTransportMismatch: true`（比对出入链路 `PeerLink::is_datagram_transport()`），使同类型 WireGuard 跳点保持直接 L3 转发，仅在数据报与流式传输边界处启用 `44 KiB` 突发限幅与 `4` 段 / `2 ms` 延迟 ACK 合并的分段转换。

在 `bwg-lax`（Linux `5.14`）`<-> contabo-fr <-> rfc-hk` 上的跨洋 Fake-TCP 与混合传输隔离实测（8 s TCP、`initcwnd 32`、Linux `bbr + fq`）：

| 路径与模式 | 负载 | WireGuard UDP（`MTU 1420`） | WireGuard Fake-TCP（`MTU 1408`） | 说明 |
|---|---|---|---|---|
| `contabo-fr -> rfc-hk`（`~190 ms`） | `P=1` / `P=4` | `151.4` / `197.8 Mbit/s` | `217.6` / `379.7 Mbit/s`（单流 `0` 重传） | 单流 `+44%`、4 流 `+92%`，绕过运营商 UDP 限速 |
| `rfc-hk -> contabo-fr`（`~190 ms`） | `P=1` / `P=4` | `211.9` / `319.3 Mbit/s` | `234.6` / `346.9 Mbit/s` | 超过 200 万包 `txQdrops = 0` |
| `bwg-lax <-> contabo-fr`（`~151 ms`，内核 `5.14`） | `P=4`（`LAX->FR` / `FR->LAX`） | `374.4` / `390.7 Mbit/s` | `386.2` / `378.0 Mbit/s`（单流 `FR->LAX 344.6`） | 内核 `5.14` 上跑满线速 |
| 两跳 `LAX <-> HK`（纯 Fake-TCP，直接 L3） | `P=1` / `P=4`（`LAX->HK` / `HK->LAX`） | `60.8/149.3` 与 `84.3/161.5 Mbit/s` | `85.4/193.6` 与 `111.6/216.5 Mbit/s` | 提升 `+30..40%`，`onlyOnTransportMismatch` 自动旁路 PEP |
| 两跳混合（`LAX` Fake-TCP `1408` `<-> FR <->` `HK` Nitrogen `4000`） | 直接 L3 + MSS 裁剪 vs 选择性 PEP | — | 直接：`58.3/153.1` 与 `111.4/177.3`（`mss 1356`）<br/>选择性 PEP：`LAX->HK P=4 144.5`（首秒 `79.7`），`HK->LAX P=1/P=4 133.4/149.6`（`mss 3960`，首秒 `35.7`） | 零 PMTUD 卡死；`44 KiB` 突发限幅将 Nitrogen 队列丢包降低 `97.2%`（`4,895 -> 135`），首秒爬坡提速 `2.8–5.9x` |

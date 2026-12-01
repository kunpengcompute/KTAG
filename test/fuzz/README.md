# KTAG 公开接口 Fuzz 测试

通过公开头文件调用产品库，不调用内部解析器或测试专用的产品接口。输入首字节选择测试组，其余字节控制操作、参数和报文。每轮限制输入长度、流数量和批次容量，避免测试驱动自身制造无界分配。

## 用例分组

| 首字节模 7 | 用例文件 | 正常路径及错误路径 |
|---|---|---|
| 0 | fuzz_api.cpp / schema_batch | Schema 增删、冻结、描述符和查找；Batch 扩容、追加、记录、详情、注释、清空；重复项、错误 ABI、非法维度及越界索引 |
| 1 | fuzz_api.cpp / domains | Store 增删、TTL 过期、版本及统计；Cache 命中、缺失、小缓冲区、增量同步、日志溢出后的快照恢复及引用生命周期 |
| 2 | fuzz_api.cpp / capture | 临时 PCAP 的 borrowed/owned 读取、EOF、interrupt、close；报文所有权及 retain/release；flow key/hash/worker；设备元数据和产品版本 |
| 3 | fuzz_provider.cpp | 自定义 Provider 注册、替换、注销；真实 flow/packet view、输出及注释；四个生命周期阶段失败和两种回调错误策略 |
| 4 | fuzz_inference.cpp | 自动生成的 ONNX 模型包及真实推理；批次扩容/清空/查询；标签、来源索引和置信度断言；manifest/scaler/路径/Schema 校验错误 |
| 5 | fuzz_packets.cpp / packets | Traffic 与 Proxy；IPv4/IPv6、TCP/UDP、双向八包、重传/乱序/间隙、HTTP/WebSocket/HTTP2/TLS/DNS/QUIC；Ethernet/RAW/SLL/SLL2；现代/兼容生命周期、超时及 flush；原始坏报文 |
| 6 | fuzz_packets.cpp / plugins | 插件加载/卸载、ID/版本、query ABI、Traffic 直接注册；缺失入口、错误 ABI、初始化失败及只保留正常插件前 1024 字节的截断文件 |

资源释放接口通过 RAII 在每轮末尾调用。错误参数使用真实分配的对象、受限长度缓冲区或 NULL，不伪造悬空句柄来制造无意义崩溃。

生成逐接口清单（静态引用审计，不等于运行覆盖率）。

```bash
python3 test/fuzz/audit_public_api.py --output /tmp/ktag-api-cases.json
```

DPDK 七个接口单列为环境依赖项。此目标不会初始化 EAL、绑定网卡或打开真实网卡收包；设备发现仅查询元数据。正常 live capture、硬件错误、分配失败及跨线程约束需要专门环境用例，不能宣称它们已经由离线 fuzz 覆盖。

## 构建

Linux/AArch64 环境需要配套的 Clang、compiler-rt、llvm-profdata、llvm-cov（建议同一套 LLVM 17），以及 Python 3、CMake、libpcap、yaml-cpp、项目 ONNX Runtime。测试资产只用 Python 标准库生成，无须安装 Python onnx/onnxruntime 包。

```bash
cd /home/s00951452/KTAG-1130/test/build
make fuzz
```

产品构建目录是 test/fuzz/product-build，入口构建目录是 test/fuzz/build。产品库与入口统一使用 Clang ASan。产品代码通过 -fsanitize=fuzzer-no-link 反馈内部覆盖分支；LLVM profile 文件名在编译时指定，无须设置 LLVM_PROFILE_FILE。普通产品构建默认关闭 KTAG_BUILD_FUZZING。

Fuzz 构建的共享库带 NODELETE，确保 libFuzzer 保存的模块 counter/PC 地址在插件 unload 后仍有效。插件句柄、Provider 状态、Registry 和 Context 仍按公开契约释放；映射本身延迟到进程结束。这不验证真实解除映射后的行为，该行为应独立使用未插入 libFuzzer 反馈的生命周期测试验证。

ONNX 夹具是 IR 8/opset 13 的 ArgMax + Softmax，输入为 [N,2]。驱动通过公开 Schema API 计算 hash 并创建临时 manifest/scaler，自动执行实际模型预测；不依赖用户模型，不读取旧 KTAG_FUZZ_MODEL_PACKAGE。输入不兼容旧版原始报文 corpus，旧样本应归档，使用本次自动生成的种子起步。

种子对报文类型和传输协议作独立组合，明确包含 TCP 上的 TLS 与 UDP 上的 QUIC，并覆盖 RAW/SLL/SLL2；避免报文类型与 TCP/UDP 选择绑定，导致深层解析路径缺失。另含 64 组模型契约配置，测试字段类型、空数组、重复特征、维度、路径越界、非法 hash、scaler 非有限数及缺失特征补零。推理分别验证正常输出、低包数过滤和补零输出；采集验证缓冲池耗尽和关闭后延迟释放。

## 运行与覆盖率

```bash
cd /home/s00951452/KTAG-1130
bash test/fuzz/run_coverage.sh 10000
```

脚本创建独立结果目录，复制全部种子，保持 ASan/LSan 开启，保存 fuzz.log、复现样本和 exit_code.txt。测试提前出错时立即停止，不生成通过结论。不要在测试及报告生成期间重新编译 output 中的库或修改源码。

迭代数应不小于实际种子文件数，脚本会检查该条件。新增种子后必须重新构建或重新执行 generate_assets.py；建议至少运行 10000 次。

正常结束后自动生成 coverage-summary.txt、coverage.json、ktag-html/index.html 和供 Xftp 下载的 ktag-coverage.tar.gz。结果目录路径记录在 test/fuzz/results/latest-public-api.txt。

统计口径保持 capture、feature、inference、appidlib、Traffic、Proxy 六个产品模块；排除 /usr、/util、/test，和原报告一致。不会通过删去零覆盖率产品文件来达到阈值。汇总分别显示行、函数和分支覆盖率。

脚本最后检查真实行覆盖率是否达到 80%。达到返回 0；未达到返回 3，并保留完整报告以定位缺口。Fuzzer 的退出码单独保存在 exit_code.txt。接口引用齐全、种子全部运行或执行三千万次，都不能替代这个实测结果，也不能承诺分支覆盖率同步达到 80%。

可以直接从 JSON 重新检查门槛。

```bash
python3 test/fuzz/check_coverage.py /实际结果目录/coverage.json --minimum 80
```

## 定位失败输入

保留本次运行产物，使用同一版本的 fuzzer 和产品库复现。

```bash
cd /实际结果目录/profiles
env -u LLVM_PROFILE_FILE /项目路径/test/fuzz/build/ktag_fuzzer /实际结果目录/artifacts/复现文件
```

首次在服务器运行建议使用 10000 次和自动生成的 corpus；根据未覆盖行补充可复现种子及调用序列，再增加迭代次数。

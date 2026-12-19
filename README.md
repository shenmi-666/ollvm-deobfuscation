# OLLVM 解混淆引擎（Python / ARM64）

基于符号执行的 ARM64 OLLVM 条件分支混淆还原工具。针对 OLLVM 混淆后产生的**条件选择分支**（`CSEL` / `CSET` / `CINC` / `CSINC` 配合 `BR`），通过符号执行还原真实控制流，并输出可直接在 IDA 中执行的字节补丁脚本。

---

## 适用场景

OLLVM 在 ARM64 上的混淆手法常见为：

- 用 `CSEL` / `CSET` / `CINC` / `CSINC` 构造条件寄存器
- 用 `BR Xn` 间接跳转，跳转目标取决于条件寄存器的值
- 真实分支被拆成"条件写入寄存器 → 寄存器跳转"两段，静态分析无法直接看出跳转去向

本工具通过符号执行推导每个 `BR` 的实际跳转目标，还原真实控制流，再将混淆跳转改写为正常的 `B` 条件跳转或无条件跳转补丁。

---

## 依赖

```
capstone      # ARM64 反汇编
keystone      # ARM64 汇编编码（生成补丁字节）
miasm         # 符号执行引擎（IR / 表达式 / 符号寄存器）
pyelftools    # 读取 ELF .text / .data 段
```

安装：

```bash
pip install capstone keystone pyelftools
# miasm 需从源码安装：https://github.com/cea-sec/miasm
```

---

## 工作原理

### 1. 符号执行引擎初始化

- 读取目标 `.so` 的 `.text` 段范围和 `.data` 段内容
- 用 miasm 构建 `Machine('aarch64l')`，加载二进制流
- 预填充 `.data` 段到符号内存环境（`fill_mem`），支持数据段中的常量参与符号计算
- 符号环境可序列化到 `symbolic_engine.pkl`，避免重复初始化开销

### 2. 逐指令符号执行 + 路径探索

从指定起始地址开始，逐条反汇编并符号执行：

- **普通指令**：送入 miasm IR 执行，更新符号寄存器状态
- **`CBZ` / `CBNZ` / `TBZ`**：拆分为"跳转"和"顺序执行"两条路径，各自入队
- **`B <cond>`（条件跳转）**：同上，按真/假条件拆分路径
- **`CSEL` / `CSET` / `CINC` / `CSINC`**：核心混淆指令，将条件结果写入目标寄存器，生成真/假两条路径，分别注入对应的条件符号值
- **`BL`（栈保护调用）**：遇到 `g_stack_chk_fail` 地址直接终止该路径，避免无意义展开
- **`RET`**：路径结束

每条路径独立维护符号上下文（`SymbolContext`），保证分支拆分后寄存器状态正确。

### 3. 路径爆炸抑制

- `explore_branch`：同一分支地址最多展开次数限制（普通分支 50 次，条件分支 5 次），防止循环导致的指数爆炸
- `ExpVisited`：记录已探索的路径签名（条件映射字符串），避免重复路径
- 单路径指令上限 2000 条，防止死循环

### 4. 链接信息收集

路径执行到 `BR Xn` 时，通过符号执行计算出 `Xn` 的值，记录跳转链接信息：

```
LinkInfo: { link_addr, cc_reg, cond }
```

- `link_addr`：`BR` 实际跳转到的地址
- `cc_reg`：该路径积累的条件寄存器名（如 `EQ`、`NE`）
- `cond`：1=真条件路径，2=假条件路径

### 5. 补丁生成

遍历所有 `BR` 链接点，根据链接数量生成补丁：

| 链接数 | 处理方式 |
|--------|---------|
| 1 条 | 直接改写为 `B <target>` |
| 2 条，同目标 | 改写为无条件 `B <target>` |
| 2 条，不同目标，同条件寄存器，一真一假 | 改写为条件跳转 `B<cc> <真目标>` + `B <假目标>`，必要时插入 `MOV` 移动指令 |

补丁输出格式为 IDA Python 脚本：

```python
import idaapi
idaapi.patch_bytes(0xADDR, b'\x00\x00\x00\x00')
```

每行一条补丁，可直接在 IDA 的 Python 控制台或脚本窗口执行，将混淆后的二进制还原为正常跳转。

---

## 使用方法

### 配置

编辑脚本开头的全局变量：

```python
g_so_path = "./libtersafe_7.7.022.28298.so"       # 要分析的 .so 路径
g_stack_chk_fail = 0x558330                        # 栈保护失败调用地址（遇到即终止路径）
funcStartAddr = 0x36FE70                          # 函数起始地址（分析入口）
```

### 条件指令扩展

如需适配其他 OLLVM 变体，修改 `cond_ins_map` 和 `branch_ins_map`，添加需要识别的条件指令：

```python
cond_ins_map = {
    capstone.arm64.ARM64_INS_CSEL,
    capstone.arm64.ARM64_INS_CSET,
    capstone.arm64.ARM64_INS_CINC,
    capstone.arm64.ARM64_INS_CSINC,
    # 在此添加其他条件指令
}
```

### 运行

```bash
python ollvm_test.py
```

输出：

- `patch.txt`：IDA 补丁脚本，包含所有跳转改写的 `patch_bytes` 调用
- 控制台打印分析耗时

### 在 IDA 中应用补丁

1. 打开目标 `.so` 的 IDA 工程
2. 打开 `patch.txt`，复制全部内容
3. IDA → Window → Python → 粘贴执行
4. 补丁将直接修改二进制字节，跳转恢复正常

---

## 文件说明

```
ollvm_test.py         主脚本（引擎 + 入口）
symbolic_engine.pkl   符号引擎序列化缓存（首次运行自动生成）
*_data.bin            .data 段二进制（首次运行需存在，用于初始化符号内存）
patch.txt             输出：IDA 补丁脚本
```

---

## 注意事项

- 仅支持 **ARM64 小端** ELF
- `.data` 段数据需预先 dump 为 `*_data.bin`，否则符号执行无法读取数据段常量
- `funcStartAddr` 需指向 OLLVM 混淆函数的起始地址，不是整个 `.so` 的入口
- 条件分支展开上限较低（5 次），遇到高度嵌套的条件混淆可能需要调大 `explore_branch` 阈值
- 补丁直接修改二进制字节，执行前建议备份原始 `.so`

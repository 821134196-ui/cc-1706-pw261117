# 本地自检两轮告警/复位现场恢复

## 逆向结论（diagnostic-08.elf，静态链接 x86-64）

- `main` 先用 `getrandom` 生成 9 个 100..999 的随机读数 `values[0..8]`（全局
  `values` @ 0x4a5b60），随后跑 **两轮** 告警流程，每轮一个告警点，每点：
  1. 建立触发态写入全局 `state` @ 0x4a5b20（60B = 15×u32），调用空钩子
     `checkpoint` @ 0x401910（函数体只有 `ret`，预留给外部采集）；
  2. 把 state 除 `type/phase/idx` 外全部清零（phase 置 2），再调一次
     `checkpoint`，即复位现场；进程末尾只 `puts("cleared")`。
- 两轮的告警点编号依次是 idx=0、idx=1。
- 第一个位置参数经 `strtol` 解析，仅校验 0..3（>3 退出码 2），不改变模拟，
  作为采集模式参数透传。

### state 布局（u32 字索引）

| 字 | 偏移 | 字段 | 触发态 | 复位态 |
|---|---|---|---|---|
| 0 | 0x00 | type | 8 | 8（保留）|
| 1 | 0x04 | phase | 1 | 2 |
| 2 | 0x08 | idx | 0 或 1 | 保留 |
| 3 | 0x0c | reading | 随机读数 | **0（清空）** |
| 4 | 0x10 | fired | `reading <= threshold` 时 1 | **0（清空）** |
| 5 | 0x14 | enable | 1 | **0（清空）** |
| 6 | 0x18 | threshold | `reading-(1-idx)` | **0（清空）** |
| 7..14 | | 预留 | 0 | 0 |

由此两种边界情形是结构性的，每次运行必然同时出现：

- idx=0：threshold = reading − 1 → **差一格，不触发**（reading > threshold）
- idx=1：threshold = reading     → **刚好碰线，触发**（reading <= threshold）

## 采集与解析

统一收集入口（重复运行都走它，GDB Python 在 `checkpoint` 入口挂断点，
每次命中原样转储 state+values，96B/条，一次运行 4 条共 384B，
单轮 192B ≪ 16 KiB 上限）：

```
python3 -I collect.py <diag> <record.bin> [mode 0-3]
python3 -I analyze.py <record.bin>
```

analyze.py 的纪律：

- 只从 phase==1 的记录恢复阈值/读数/触发结果；phase==2 的零值仅用于核对
  复位是否清空，**绝不当成阈值 0、读数 0 的告警**；
- 不信任二进制给出的 fired，独立按 `reading <= threshold` 复核；
- 独立复核阈值公式、复位清零完整性、配对关系；记录被截断/篡改直接报错。

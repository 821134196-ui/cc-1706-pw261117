#!/usr/bin/env python3
"""
collect.py — 统一采集入口（重复运行都走这里）。

诊断程序 diag 每轮对 1 个告警点先建立触发态、再复位，两轮共 4 次
调用空函数 checkpoint(0x401910)。我们在该入口挂 GDB Python 断点，每次
命中把全局 state(0x4a5b20, 60B) 与 values(0x4a5b60, 36B) 原样落盘，
单条记录固定 96 字节（60+36），一次运行 4 条 = 384 字节，远小于 16 KiB。

用法:
  python3 -I collect.py <diag路径> <输出记录文件> [模式0-3，默认0]
记录为纯二进制，配套 analyze.py 解析恢复两轮阈值/读数/触发结果。
"""
import os
import subprocess
import sys

GDB_SCRIPT_TEMPLATE = r'''
python
import gdb

STATE_ADDR = 0x4a5b20
STATE_SIZE = 60
VALUES_ADDR = 0x4a5b60
VALUES_SIZE = 36
OUT_PATH = "__OUT_PATH__"

class Checkpoint(gdb.Breakpoint):
    def __init__(self, path):
        super().__init__("*0x401910", internal=True)
        self.fh = open(path, "wb")
        self.n = 0
        self.silent = True
    def stop(self):
        inf = gdb.selected_inferior()
        state = bytes(inf.read_memory(STATE_ADDR, STATE_SIZE))
        values = bytes(inf.read_memory(VALUES_ADDR, VALUES_SIZE))
        self.fh.write(state + values)
        self.n += 1
        return False                                  # 不停下，自动继续
    def close(self):
        self.fh.flush()
        self.fh.close()

bp = Checkpoint(OUT_PATH)
gdb.execute("run")
bp.close()
gdb.execute("quit")
end
'''

def main():
    if len(sys.argv) < 3:
        print("usage: collect.py <diag> <record.bin> [mode 0-3]", file=sys.stderr)
        return 2
    diag, record = sys.argv[1], sys.argv[2]
    mode = sys.argv[3] if len(sys.argv) > 3 else "0"
    if mode not in ("0", "1", "2", "3"):
        print("mode must be 0..3", file=sys.stderr)
        return 2
    if not os.path.isfile(diag):
        print("diag not found:", diag, file=sys.stderr)
        return 2

    record_abs = os.path.abspath(record)
    os.makedirs(os.path.dirname(record_abs), exist_ok=True)
    if '"' in record_abs:
        print("record path must not contain double quotes", file=sys.stderr)
        return 2
    script = GDB_SCRIPT_TEMPLATE.replace("__OUT_PATH__", record_abs)
    # 用临时命令文件承载多行 python 块，避免 -ex 按行拆分
    cmdfile = record_abs + ".gdb"
    with open(cmdfile, "w") as fh:
        fh.write(script)

    # 模式经第一个位置参数传给 diag（二进制只校验 0..3，不改变模拟）
    cmd = ["gdb", "-q", "-batch", "-x", cmdfile, "--args", diag, mode]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True)
    os.unlink(cmdfile)

    if os.path.isfile(record_abs):
        size = os.path.getsize(record_abs)
        n = size // 96
        rounds = 2 if n >= 4 else 1
        per_round = size // max(1, rounds)
        print("hits=%d rounds=%d bytes=%d (per-round %d B, limit 16384 B)"
              % (n, rounds, size, per_round))
        if n != 4 or size % 96 != 0:
            print("WARNING: expected 4 complete 96B records, got %d" % n,
                  file=sys.stderr)
            print(r.stdout, file=sys.stderr)
            return 1
        if per_round > 16384:
            print("ERROR: per-round record %d B exceeds 16 KiB" % per_round,
                  file=sys.stderr)
            return 1
    else:
        print("no record produced\n" + r.stdout, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

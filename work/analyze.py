#!/usr/bin/env python3
"""
analyze.py — 解析 collect.py 落盘的二进制记录，恢复两轮告警现场。

记录布局：每条 96B = state(60B, 15 个 uint32) + values(36B, 9 个 uint32)。
state 字段（逆向自 main，偏移量相对 0x4a5b20）：
  [0] +0x00 type       告警类型，恒为 8，复位也保留
  [1] +0x04 phase      1=触发态现场, 2=复位后现场
  [2] +0x08 idx        告警点编号（两轮依次 0、1，复位保留）
  [3] +0x0c reading    触发读数（复位清零）
  [4] +0x10 fired      触发判定 reading <= threshold -> 1，否则 0（复位清零）
  [5] +0x14 enable     恒为 1 的使能/计数位（复位清零），不是阈值
  [6] +0x18 threshold  阈值 = reading - (1 - idx)（复位清零）
  [7..14]              预留字段，全程为 0
两次连续 checkpoint 构成一个告警点的「触发 + 复位」配对，共两轮。

关键纪律：复位记录里 reading/threshold/fired 的 0 是清空结果，
绝不允许当成一次阈值=0、读数=0 的告警；只从 phase==1 的记录恢复。
"""
import struct
import sys

REC = 96
STATE_WORDS = 15
# state 各字的语义索引
TYPE, PHASE, IDX, READING, FIRED, ENABLE, THRESHOLD = range(7)


def load(path):
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) % REC != 0:
        raise ValueError("记录长度 %d 不是 %d 的整数倍" % (len(blob), REC))
    out = []
    for off in range(0, len(blob), REC):
        chunk = blob[off:off + REC]
        state = struct.unpack("<%dI" % STATE_WORDS, chunk[:60])
        values = struct.unpack("<9I", chunk[60:96])
        out.append((state, values))
    return out


def check_reset(raw):
    """复位态：type/phase/idx 保留，其余 12 个字必须全 0。"""
    return raw[PHASE] == 2 and all(w == 0 for w in raw[3:])


def recover(records):
    """把命中按 (phase1 触发, phase2 复位) 配对，每对对应一轮。"""
    rounds = []
    pending = None
    for raw, values in records:
        if raw[PHASE] == 1:
            if pending is not None:
                raise ValueError("缺少复位记录: idx=%s" % pending["idx"])
            # 结构完整性检查：type 固定 8、预留字全 0、使能位为 1
            if raw[TYPE] != 8 or raw[ENABLE] != 1 or any(raw[7:]):
                raise ValueError("触发态结构异常: %r" % (raw,))
            # 独立复核阈值公式 threshold = reading - (1 - idx)
            expect_t = raw[READING] - (1 - raw[IDX])
            if expect_t != raw[THRESHOLD]:
                raise ValueError("阈值公式不符: %r" % (raw,))
            pending = {
                "idx": raw[IDX],
                "reading": raw[READING],
                "threshold": raw[THRESHOLD],
                "fired": raw[FIRED],
                "values": values,
                "raw": raw,
            }
        elif raw[PHASE] == 2:
            if pending is None:
                raise ValueError("出现无触发前置的复位记录")
            if raw[TYPE] != 8 or raw[IDX] != pending["idx"]:
                raise ValueError("复位记录与触发记录不配对: %r" % (raw,))
            if not check_reset(raw):
                raise ValueError("复位未清空干净: %r" % (raw,))
            pending["reset_raw"] = raw
            rounds.append(pending)
            pending = None
        else:
            raise ValueError("未知 phase=%s" % raw[PHASE])
    if pending is not None:
        raise ValueError("末尾触发记录缺少复位")
    return rounds


def main():
    if len(sys.argv) != 2:
        print("usage: analyze.py <record.bin>", file=sys.stderr)
        return 2
    rounds = recover(load(sys.argv[1]))

    for r, it in enumerate(rounds):
        t, v, f = it["threshold"], it["reading"], it["fired"]
        expect = 1 if v <= t else 0          # 独立复核，不信任二进制给的 fired
        if expect != f:
            print("  !! 第%d轮 fired(%d) 与读数/阈值关系(%d) 矛盾"
                  % (r + 1, f, expect))
        if v == t:
            edge = "刚好碰线"
        elif v == t + 1:
            edge = "差一格"
        else:
            edge = "差 %d 格" % (v - t)
        rs = it["reset_raw"]
        cleared = all(w == 0 for w in rs[3:])
        print("==== 第 %d 轮  告警点 idx=%d ====" % (r + 1, it["idx"]))
        print("  阈值 threshold = %d" % t)
        print("  读数 reading   = %d" % v)
        print("  判定 fired     = %d  (%s, reading %s threshold)"
              % (f, "触发" if f else "未触发",
                 "<=" if v <= t else ">"))
        print("  边界情形       = %s" % edge)
        print("  复位后现场     = type=%d phase=%d idx=%d, "
              "reading/fired/enable/threshold 全 0 -> %s"
              % (rs[0], rs[1], rs[2], "已清空，零值非告警" if cleared else "异常"))
        print()

    # 汇总，并强制覆盖两种边界情形
    edges = set()
    for it in rounds:
        if it["reading"] == it["threshold"]:
            edges.add("touch")
        if it["reading"] == it["threshold"] + 1:
            edges.add("miss-by-one")
    print("边界覆盖: 碰线=%s 差一格=%s"
          % ("是" if "touch" in edges else "否",
             "是" if "miss-by-one" in edges else "否"))
    if {"touch", "miss-by-one"} - edges:
        print("提示: 本次运行未覆盖全部边界情形，可重跑 collect.py 再采样")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

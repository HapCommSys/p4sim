#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

"""Print the entries of CoDel's control_law table (codel.p4): INTERVAL / sqrt(count)
in nanoseconds, for count 1 to 64 one by one and above that for ranges in which
the gap changes by at most 3 % (the gap of a range is that of its geometric mean).
flowtable_0.txt holds this output."""

import math

INTERVAL_NS = 100_000_000  # INTERVAL of codel.p4, 100 ms
LAST = 65535  # beyond it, the default action of the table

ranges = [(c, c) for c in range(1, 65)]
low = 65
while low <= LAST:
    high = min(LAST, max(low, int(low * 1.06)))
    ranges.append((low, high))
    low = high + 1

for low, high in ranges:
    gap = round(INTERVAL_NS / math.sqrt(math.sqrt(low * high)))
    print(f"table_add MyEgress.control_law MyEgress.set_gap {low}->{high} => {gap} 1")

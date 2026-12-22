# -*- coding: utf-8 -*-
"""枚举固件中含外设关键词的 ASCII 串，辅助判断辅助 DMA 块通道用途。"""
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
d = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()

kw = ("USB", "CF ", "EXPEED", "LIVE", "CCD", "CMOS", "SENSOR", "CAMERA",
      "PTP", "IEEE", "1394", "HDMI", "VIDEO", "BUS", "DMA", "FLASH",
      "CARD", "MEMORY", "PRINT", "PICTURE", "MOVIE", "RECORD", "LV")
for m in re.finditer(rb"[\x20-\x7e]{4,}", d):
    s = m.group().decode()
    if any(k in s for k in kw):
        print("0x%06X  %s" % (m.start(), s[:60]))

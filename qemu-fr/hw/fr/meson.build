fr_ss = ss.source_set()
fr_ss.add(when: 'CONFIG_FR_D300', if_true: files(
    'nikon_d300.c',
    'd300_ui.c',
    'd300_ser50.c',
    'd300_watch.c',
    'd300_ctr5c.c',
    'd300_evt.c',
    'd300_disp.c',
    'd300_done.c',
    'd300_dual60.c',
    'd300_cf.c',
    'd300_expeed.c',
    'd300_iolog.c',
    'd300_lcd.c',
    'd300_dev5c.c',
    'd300_flash.c',
    'd300_fwpeer.c',
    'd300_key.c',
))

hw_arch += {'fr': fr_ss}

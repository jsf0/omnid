#!/usr/bin/env python3
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'src/omnid-privsep.adb'
text = path.read_text()
required = [
    'Stage_Privileged (U (R.Path), "pf.conf"',
    'Stage_Privileged (U (R.Path), "wg-private.key"',
    'Stage_Privileged (U (R.Psk_Path), "wg-peer.psk"',
    'Stage_Privileged (U (R.Path), "dhcpd.conf"',
    'Stage_Privileged (U (R.Path), "unbound.conf"',
    'Stage_Privileged (U (R.Path), "bgpd.conf"',
    'Read_Privileged_Capped (U (R.Path), 64 * 1024, False)',
    'R.Has_Psk and then not Valid_Regfile (U (R.Psk_Path))',
]
missing = [item for item in required if item not in text]
forbidden = [
    'Args.Append (U (R.Path));',
    'Sys.Read_File_Capped (U (R.Path), 64 * 1024)',
    'R.Has_Psk and then not Valid_Path (U (R.Psk_Path))',
]
present = [item for item in forbidden if item in text]
if missing or present:
    print('FAIL privileged-dispatch-staging', 'missing=', missing, 'forbidden=', present)
    raise SystemExit(1)
print('PASS privileged-dispatch-staging')

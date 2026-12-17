# Config O-MVLL dung chung cho moi to hop ky thuat (dung boi CLI `obfuscate` va gen_combos.sh).
#   OMVLL_TECH  = tap con cua "str,bcf,fla" (StringEncoding, ControlFlowBreaking, ControlFlowFlattening)
#   OMVLL_FUNCS = danh sach ten ham, cach nhau dau phay; rong = moi ham
import os
import omvll
from functools import lru_cache

TECH = {t for t in os.environ.get("OMVLL_TECH", "").split(",") if t}
FUNCS = {f for f in os.environ.get("OMVLL_FUNCS", "").split(",") if f}

def _want(func):
    return not FUNCS or func.name in FUNCS

class GenericConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, module, func, string):
        return "str" in TECH and _want(func)
    def break_control_flow(self, module, func):
        return omvll.BreakControlFlowOpt("bcf" in TECH and _want(func))
    def flatten_cfg(self, module, func):
        return omvll.ControlFlowFlatteningOpt("fla" in TECH and _want(func))

@lru_cache(maxsize=1)
def omvll_get_config():
    return GenericConfig()

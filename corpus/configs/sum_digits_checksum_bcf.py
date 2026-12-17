import omvll
from functools import lru_cache

class MyConfig(omvll.ObfuscationConfig):
    def break_control_flow(self, module, func):
        if func.name == "sum_digits_checksum":
            return omvll.BreakControlFlowOpt(True)
        return None

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

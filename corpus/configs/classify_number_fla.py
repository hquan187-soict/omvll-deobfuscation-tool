import omvll
from functools import lru_cache

# Tuan C: chi bat ControlFlowFlattening cho classify_number
class MyConfig(omvll.ObfuscationConfig):
    def flatten_cfg(self, mod, func):
        return omvll.ControlFlowFlatteningOpt(func.name == "classify_number")

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

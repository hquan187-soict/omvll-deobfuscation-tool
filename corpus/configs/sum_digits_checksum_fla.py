import omvll
from functools import lru_cache

# Tuan C: chi bat ControlFlowFlattening cho sum_digits_checksum
class MyConfig(omvll.ObfuscationConfig):
    def flatten_cfg(self, mod, func):
        return omvll.ControlFlowFlatteningOpt(func.name == "sum_digits_checksum")

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

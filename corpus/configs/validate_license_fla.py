import omvll
from functools import lru_cache

# Tuan C: chi bat ControlFlowFlattening cho validate_license
class MyConfig(omvll.ObfuscationConfig):
    def flatten_cfg(self, mod, func):
        return omvll.ControlFlowFlatteningOpt(func.name == "validate_license")

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

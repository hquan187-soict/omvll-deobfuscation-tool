import omvll
from functools import lru_cache

# Tuan 12: combo = StringEncoding + ControlFlowBreaking tren CUNG ham validate_license
class MyConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, module, func, string):
        return func.name == "validate_license"
    def break_control_flow(self, module, func):
        if func.name == "validate_license":
            return omvll.BreakControlFlowOpt(True)
        return None

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

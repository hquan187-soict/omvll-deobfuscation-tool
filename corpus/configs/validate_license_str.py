import omvll
from functools import lru_cache

class MyConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, module, func, string):
        if func.name == "validate_license":
            return True
        return False

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()

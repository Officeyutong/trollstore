#include <stdint.h>
int32_t __isOSVersionAtLeast(int32_t Major, int32_t Minor, int32_t Subminor) { (void)Major; (void)Minor; (void)Subminor; return 1; }
int32_t __isPlatformVersionAtLeast(uint32_t Platform, int32_t Major, int32_t Minor, int32_t Subminor) { (void)Platform; (void)Major; (void)Minor; (void)Subminor; return 1; }

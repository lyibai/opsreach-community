#include <stdint.h>
typedef struct or_aud or_aud;
or_aud *or_aud_open(int loopback);
int or_aud_read(or_aud *a, int16_t *out, int frames);
int or_aud_write(or_aud *a, const int16_t *in, int frames);
void or_aud_close(or_aud *a);
int or_aud_mute(int on); /* 本机扬声器静音 / 恢复原状；默认设备换了会跟着换 */

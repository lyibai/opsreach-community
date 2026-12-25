#ifndef OR_CODEC_H
#define OR_CODEC_H
#include <stdint.h>
#include <stddef.h>
typedef struct or_enc or_enc;
enum { OR_AV1 = 1, OR_VP9 = 2 };
/* yuv444=1 保留全色度（彩色小字不发糊）；speed 越大越快 */
or_enc *or_open(int codec, int w, int h, int yuv444, int threads, int speed);
/* dirty: 每 64x64 一字节，1=有变化；NULL=全部。q: 0..63。返回字节数，<0 失败 */
int or_encode(or_enc *e, const uint8_t *bgra, int st, const uint8_t *chg, const uint8_t *dirty, int q, int key, int ref, int dst, const uint8_t **out, int *is_key);
void or_hash(const uint8_t *p, int stride, int w, int h, const uint8_t *mask, uint64_t *out);
void or_set_speed(or_enc *e, int speed);
void or_close(or_enc *e);
/* 比较两帧，写出 64x64 脏块表，返回脏块数量，并把变化行同步到 prev */
int or_diff(const uint8_t *cur, int cur_stride, uint8_t *prev, int prev_stride, int w, int h, uint8_t *dirty);
#endif

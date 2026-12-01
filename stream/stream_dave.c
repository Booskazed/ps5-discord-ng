#include "stream_dave.h"
#include "stream_log.h"

#include <dave/dave.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PENDING_TRANS 16

struct pending_trans {
    int used;
    uint16_t id;
    uint16_t version;
};

struct stream_dave {
    pthread_mutex_t mtx;
    DAVESessionHandle sess;
    DAVEEncryptorHandle enc;
    DAVEKeyRatchetHandle ratchet;

    uint16_t protocol_version;
    uint16_t active_version;
    uint64_t group_id;
    char self_user_id[64];
    uint32_t video_ssrc;
    uint32_t audio_ssrc;

    struct pending_trans pending[MAX_PENDING_TRANS];
};

static void dave_mls_fail_cb(const char *source, const char *reason, void *ud) {
    (void)ud;
    slog("[dave] MLS failure (%s): %s\n", source ? source : "?", reason ? reason : "?");
}

static void pending_set(stream_dave_t *d, uint16_t id, uint16_t ver) {
    for (int i = 0; i < MAX_PENDING_TRANS; i++) {
        if (d->pending[i].used && d->pending[i].id == id) {
            d->pending[i].version = ver;
            return;
        }
    }
    for (int i = 0; i < MAX_PENDING_TRANS; i++) {
        if (!d->pending[i].used) {
            d->pending[i].used = 1;
            d->pending[i].id = id;
            d->pending[i].version = ver;
            return;
        }
    }
}

static int pending_take(stream_dave_t *d, uint16_t id, uint16_t *out_ver) {
    for (int i = 0; i < MAX_PENDING_TRANS; i++) {
        if (d->pending[i].used && d->pending[i].id == id) {
            *out_ver = d->pending[i].version;
            d->pending[i].used = 0;
            return 1;
        }
    }
    return 0;
}

static void update_encryptor_ratchet_locked(stream_dave_t *d, uint16_t ver) {
    if (ver == 0) {
        daveEncryptorSetPassthroughMode(d->enc, true);
        d->active_version = 0;
        slog("[dave] encryptor -> passthrough (v0)\n");
        return;
    }

    DAVEKeyRatchetHandle nr = daveSessionGetKeyRatchet(d->sess, d->self_user_id);
    if (!nr) {
        slog("[dave] WARNING: daveSessionGetKeyRatchet(%s) returned NULL\n", d->self_user_id);
        return;
    }
    daveEncryptorSetKeyRatchet(d->enc, nr);
    if (d->ratchet) daveKeyRatchetDestroy(d->ratchet);
    d->ratchet = nr;
    daveEncryptorSetPassthroughMode(d->enc, false);
    d->active_version = ver;
    slog("[dave] encryptor -> E2EE ACTIVE (v%u)\n", (unsigned)ver);
}

stream_dave_t *stream_dave_create(void) {
    stream_dave_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    pthread_mutex_init(&d->mtx, NULL);
    d->sess = daveSessionCreate(NULL, NULL, dave_mls_fail_cb, d);
    d->enc  = daveEncryptorCreate();
    if (!d->sess || !d->enc) {
        stream_dave_destroy(d);
        return NULL;
    }
    daveEncryptorSetPassthroughMode(d->enc, true);
    slog("[dave] created session+encryptor (max_ver=%u)\n",
         (unsigned)daveMaxSupportedProtocolVersion());
    return d;
}

void stream_dave_destroy(stream_dave_t *d) {
    if (!d) return;
    pthread_mutex_lock(&d->mtx);
    if (d->enc) daveEncryptorDestroy(d->enc);
    if (d->ratchet) daveKeyRatchetDestroy(d->ratchet);
    if (d->sess) daveSessionDestroy(d->sess);
    d->enc = NULL;
    d->ratchet = NULL;
    d->sess = NULL;
    pthread_mutex_unlock(&d->mtx);
    pthread_mutex_destroy(&d->mtx);
    free(d);
}

static void reinit_locked(stream_dave_t *d, uint8_t **out_kp, size_t *out_kp_len) {
    if (out_kp) *out_kp = NULL;
    if (out_kp_len) *out_kp_len = 0;
    memset(d->pending, 0, sizeof(d->pending));

    if (d->protocol_version > 0) {
        daveSessionInit(d->sess, d->protocol_version, d->group_id, d->self_user_id);
        uint8_t *kp = NULL;
        size_t kplen = 0;
        daveSessionGetMarshalledKeyPackage(d->sess, &kp, &kplen);
        if (kp && kplen > 0) {
            if (out_kp && out_kp_len) {
                uint8_t *copy = malloc(kplen);
                if (copy) {
                    memcpy(copy, kp, kplen);
                    *out_kp = copy;
                    *out_kp_len = kplen;
                }
            }
            daveFree(kp);
        }
        slog("[dave] session init v%u group=%llu user=%s kp=%zu B\n",
             (unsigned)d->protocol_version, (unsigned long long)d->group_id,
             d->self_user_id, out_kp_len ? *out_kp_len : 0);
    } else {
        daveSessionReset(d->sess);
        daveEncryptorSetPassthroughMode(d->enc, true);
        d->active_version = 0;
        slog("[dave] session reset (passthrough v0)\n");
    }
}

int stream_dave_init(stream_dave_t *d,
                     uint16_t protocol_version,
                     uint64_t rtc_channel_id,
                     const char *self_user_id,
                     uint32_t video_ssrc,
                     uint32_t audio_ssrc,
                     uint8_t **out_kp, size_t *out_kp_len) {
    if (!d) return -1;
    pthread_mutex_lock(&d->mtx);
    d->protocol_version = protocol_version;
    d->group_id = rtc_channel_id;
    snprintf(d->self_user_id, sizeof(d->self_user_id), "%s", self_user_id ? self_user_id : "");
    d->video_ssrc = video_ssrc;
    d->audio_ssrc = audio_ssrc;

    if (video_ssrc) daveEncryptorAssignSsrcToCodec(d->enc, video_ssrc, DAVE_CODEC_H264);
    if (audio_ssrc) daveEncryptorAssignSsrcToCodec(d->enc, audio_ssrc, DAVE_CODEC_OPUS);
    daveEncryptorSetPassthroughMode(d->enc, true);
    d->active_version = 0;

    reinit_locked(d, out_kp, out_kp_len);
    pthread_mutex_unlock(&d->mtx);
    return 0;
}

void stream_dave_add_user(stream_dave_t *d, const char *user_id) {
    if (!d || !user_id || !user_id[0]) return;
    pthread_mutex_lock(&d->mtx);
    daveSessionAddRecognizedUser(d->sess, user_id);
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_remove_user(stream_dave_t *d, const char *user_id) {
    if (!d || !user_id || !user_id[0]) return;
    pthread_mutex_lock(&d->mtx);
    daveSessionRemoveRecognizedUser(d->sess, user_id);
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_on_external_sender(stream_dave_t *d, const uint8_t *data, size_t len) {
    if (!d || !data || len == 0) return;
    pthread_mutex_lock(&d->mtx);
    daveSessionSetExternalSender(d->sess, data, len);
    slog("[dave] set external sender (%zu B)\n", len);
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_on_proposals(stream_dave_t *d, const uint8_t *data, size_t len,
                              uint8_t **out_cw, size_t *out_cw_len) {
    if (out_cw) *out_cw = NULL;
    if (out_cw_len) *out_cw_len = 0;
    if (!d || !data || len == 0) return;

    pthread_mutex_lock(&d->mtx);
    uint8_t *cw = NULL;
    size_t cw_len = 0;
    daveSessionProcessProposals(d->sess, data, len, &cw, &cw_len);
    if (cw && cw_len > 0) {
        if (out_cw && out_cw_len) {
            uint8_t *copy = malloc(cw_len);
            if (copy) {
                memcpy(copy, cw, cw_len);
                *out_cw = copy;
                *out_cw_len = cw_len;
            }
        }
        daveFree(cw);
        slog("[dave] processed proposals (%zu B) -> commit/welcome (%zu B)\n",
             len, out_cw_len ? *out_cw_len : 0);
    }
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_on_commit(stream_dave_t *d, const uint8_t *data, size_t len,
                           uint16_t *out_transition_id, int *out_send_ready, int *out_invalid) {
    *out_transition_id = 0;
    *out_send_ready = 0;
    *out_invalid = 0;
    if (!d || !data || len < 3) return;

    uint16_t tid = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
    *out_transition_id = tid;

    pthread_mutex_lock(&d->mtx);
    DAVECommitResultHandle res = daveSessionProcessCommit(d->sess, data + 2, len - 2);
    if (!res) {
        *out_invalid = 1;
    } else if (daveCommitResultIsFailed(res)) {
        slog("[dave] commit FAILED (tid=%u)\n", (unsigned)tid);
        *out_invalid = 1;
    } else if (daveCommitResultIsIgnored(res)) {
        slog("[dave] commit ignored (tid=%u)\n", (unsigned)tid);
    } else {
        slog("[dave] commit OK (tid=%u)\n", (unsigned)tid);
        if (tid == 0) {
            update_encryptor_ratchet_locked(d, d->protocol_version);
        } else {
            pending_set(d, tid, d->protocol_version);
            *out_send_ready = 1;
        }
    }
    if (res) daveCommitResultDestroy(res);
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_on_welcome(stream_dave_t *d, const uint8_t *data, size_t len,
                            uint16_t *out_transition_id, int *out_send_ready, int *out_invalid) {
    *out_transition_id = 0;
    *out_send_ready = 0;
    *out_invalid = 0;
    if (!d || !data || len < 3) return;

    uint16_t tid = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
    *out_transition_id = tid;

    pthread_mutex_lock(&d->mtx);
    DAVEWelcomeResultHandle res = daveSessionProcessWelcome(d->sess, data + 2, len - 2);
    if (!res) {
        slog("[dave] welcome FAILED (tid=%u)\n", (unsigned)tid);
        *out_invalid = 1;
    } else {
        slog("[dave] welcome OK (tid=%u)\n", (unsigned)tid);
        if (tid == 0) {
            update_encryptor_ratchet_locked(d, d->protocol_version);
        } else {
            pending_set(d, tid, d->protocol_version);
            *out_send_ready = 1;
        }
        daveWelcomeResultDestroy(res);
    }
    pthread_mutex_unlock(&d->mtx);
}

int stream_dave_prepare_transition(stream_dave_t *d, uint16_t transition_id, uint16_t protocol_version) {
    if (!d) return 0;
    pthread_mutex_lock(&d->mtx);
    slog("[dave] prepare_transition(tid=%u, v%u)\n", (unsigned)transition_id, (unsigned)protocol_version);
    pending_set(d, transition_id, protocol_version);
    if (protocol_version == 0) {
        daveEncryptorSetPassthroughMode(d->enc, true);
    }
    int send_ready = 0;
    if (transition_id == 0) {
        uint16_t ver = protocol_version;
        pending_take(d, 0, &ver);
        d->protocol_version = ver;
        update_encryptor_ratchet_locked(d, ver);
    } else {
        send_ready = 1;
    }
    pthread_mutex_unlock(&d->mtx);
    return send_ready;
}

void stream_dave_execute_transition(stream_dave_t *d, uint16_t transition_id) {
    if (!d) return;
    pthread_mutex_lock(&d->mtx);
    uint16_t ver = d->protocol_version;
    if (pending_take(d, transition_id, &ver)) {
        slog("[dave] execute_transition(tid=%u -> v%u)\n", (unsigned)transition_id, (unsigned)ver);
        d->protocol_version = ver;
        update_encryptor_ratchet_locked(d, ver);
    } else {
        slog("[dave] execute_transition(tid=%u) not pending\n", (unsigned)transition_id);
    }
    pthread_mutex_unlock(&d->mtx);
}

void stream_dave_prepare_epoch(stream_dave_t *d, uint16_t epoch, uint16_t protocol_version,
                               uint8_t **out_kp, size_t *out_kp_len) {
    if (out_kp) *out_kp = NULL;
    if (out_kp_len) *out_kp_len = 0;
    if (!d) return;
    pthread_mutex_lock(&d->mtx);
    slog("[dave] prepare_epoch(epoch=%u, v%u)\n", (unsigned)epoch, (unsigned)protocol_version);
    if (epoch == 1) {
        d->protocol_version = protocol_version;
        reinit_locked(d, out_kp, out_kp_len);
    }
    pthread_mutex_unlock(&d->mtx);
}

int stream_dave_encrypt(stream_dave_t *d, int is_video, uint32_t ssrc,
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!d) return -1;
    pthread_mutex_lock(&d->mtx);
    DAVEMediaType mt = is_video ? DAVE_MEDIA_TYPE_VIDEO : DAVE_MEDIA_TYPE_AUDIO;
    DAVEEncryptorResultCode rc = daveEncryptorEncrypt(d->enc, mt, ssrc,
                                                      in, in_len,
                                                      out, out_cap, out_len);
    pthread_mutex_unlock(&d->mtx);
    return (rc == DAVE_ENCRYPTOR_RESULT_CODE_SUCCESS) ? 0 : -(int)rc;
}

uint16_t stream_dave_active_version(stream_dave_t *d) {
    if (!d) return 0;
    pthread_mutex_lock(&d->mtx);
    uint16_t v = d->active_version;
    pthread_mutex_unlock(&d->mtx);
    return v;
}

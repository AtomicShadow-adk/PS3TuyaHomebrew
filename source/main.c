/*
 * LamparaPS3 - alterna una bombilla Tuya (protocolo 3.5, AES-128-GCM) desde la PS3.
 * Headless: sin graficos, sale al XMB con sysProcessExit(0).
 *
 * Handshake v3.5 (identico a TinyTuya, core/XenonDevice.py):
 *   1) cmd 0x03  cliente -> lampara : client_nonce(16)            [clave = local_key]
 *   2) cmd 0x04  lampara -> cliente : retcode(4)? server_nonce(16) HMAC(local_key, client_nonce)(32)
 *   3) cmd 0x05  cliente -> lampara : HMAC(local_key, server_nonce)(32)  [clave = local_key]
 *   clave de sesion = AES-GCM-ENCRYPT(local_key, iv=client_nonce[0:12], sin AAD,
 *                                     client_nonce XOR server_nonce)[0:16]   (solo el ciphertext)
 *   4) cmd 0x0D  cliente -> lampara : "3.5"+12*0x00 + JSON         [clave = sesion]
 *
 * Trama 6699: 00006699 | 0000 | seq(4) | cmd(4) | len(4) | iv(12) | cifrado | tag(16) | 00009966
 *   len = 12 + len(cifrado) + 16 ; AAD del GCM = bytes 4..17 (14 bytes) de la cabecera.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
/* IMPORTANTE (PSL1GHT): <net/net.h> va primero. Trae sockets, poll, sockaddr_in y define
 * struct timeval. NO incluir <sys/socket.h>: es la capa de syscalls y genera el warning de
 * "struct timeval declared inside parameter list" si va antes. */
#include <net/net.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/process.h>
#include <polarssl/gcm.h>
#include <polarssl/sha256.h>
#include "config.h"
#ifndef SO_NBIO
#include <fcntl.h> /* solo el host de pruebas (en la PS3 SO_NBIO existe) */
#endif

#if defined(__powerpc__) || defined(__powerpc64__)
#define LAMP_PS3 1
#endif

#ifndef CONNECT_MS
#define CONNECT_MS 3000 /* plazo para conectar a la lampara */
#endif
#ifndef RX_FIRST_MS
#define RX_FIRST_MS 2500 /* plazo para cada respuesta de la lampara */
#endif
#define RX_PUSH_MS 300 /* espera extra por el push de estado tras la primera respuesta */
#ifndef LAMP_PORT
#define LAMP_PORT 6668
#endif
#ifndef DIR_XMLHOST
#define DIR_XMLHOST "/dev_hdd0/xmlhost/"
#endif

#define STATE_FILE DIR_XMLHOST "lampara_estado.txt"
#define XML_FILE   DIR_XMLHOST "lampara.xml"
#define LOG_FILE   DIR_XMLHOST "lampara_log.txt"
#ifndef LOG_FILE2
#define LOG_FILE2  "/dev_hdd0/tmp/lampara_log.txt"
#endif
#ifndef LOG_FILE3
#define LOG_FILE3  "/dev_usb000/lampara_log.txt"
#endif
#define CMD_FILE   DIR_XMLHOST "lampara_cmd.txt" /* alternativa si webMAN no pasa argv */

/* La clave debe medir exactamente 16 bytes (AES-128). Falla al compilar si no. */
typedef char lamp_key_must_be_16_chars[(sizeof(LAMP_KEY) - 1 == 16) ? 1 : -1];

#define HDR_LEN   18
#define IV_LEN    12
#define TAG_LEN   16
#define TAIL_LEN  4
#define MAX_FRAME 512

#define CMD_SESS_KEY_START  0x03
#define CMD_SESS_KEY_RESP   0x04
#define CMD_SESS_KEY_FINISH 0x05
#define CMD_CONTROL_NEW     0x0D
#define CMD_DP_QUERY_NEW    0x10

/* ------------------------------------------------------------------ */
/* Tiempo y log                                                        */
/* ------------------------------------------------------------------ */
#if defined(__powerpc64__) || defined(__powerpc__)
#define TB_PER_MS 79800ULL /* timebase de la PS3: 79.8 MHz */
static uint64_t timebase(void) {
    uint64_t tb;
    __asm__ volatile("mftb %0" : "=r"(tb));
    return tb;
}
#else
#define TB_PER_MS 1000000ULL /* host de pruebas: nanosegundos */
static uint64_t timebase(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

/* El log se escribe en 3 sitios a la vez (el primero que puedas leer te sirve):
 *   /dev_hdd0/xmlhost/lampara_log.txt, /dev_hdd0/tmp/lampara_log.txt, /dev_usb000/lampara_log.txt */
static FILE *g_logs[3] = {NULL, NULL, NULL};
static uint64_t g_t0 = 0;

static FILE *open_log(const char *path) {
    FILE *f = fopen(path, "a"); /* historial; se reinicia al pasar de 32 KB */
    if (f) {
        fseek(f, 0, SEEK_END);
        if (ftell(f) > 32768L) { fclose(f); f = fopen(path, "w"); }
    }
    return f;
}

static void lg(const char *fmt, ...) {
    int k;
    for (k = 0; k < 3; k++) {
        va_list ap;
        FILE *f = g_logs[k];
        if (!f) continue;
        fprintf(f, "[%5lu ms] ", (unsigned long)((timebase() - g_t0) / TB_PER_MS));
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fputc('\n', f);
        fflush(f);
    }
}

static void lg_hex(const char *label, const unsigned char *p, size_t n) {
    int k;
    size_t i, lim = n > 128 ? 128 : n;
    for (k = 0; k < 3; k++) {
        FILE *f = g_logs[k];
        if (!f) continue;
        fprintf(f, "[%5lu ms] %s (%lu bytes):", (unsigned long)((timebase() - g_t0) / TB_PER_MS),
                label, (unsigned long)n);
        for (i = 0; i < lim; i++) fprintf(f, " %02x", p[i]);
        if (lim < n) fprintf(f, " ...");
        fputc('\n', f);
        fflush(f);
    }
}

/* ------------------------------------------------------------------ */
/* Utilidades                                                          */
/* ------------------------------------------------------------------ */
static void put_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static uint32_t get_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Aleatorio "suficiente" (no hay /dev/urandom en la PS3): SHA-256 del timebase + contador. */
static uint32_t g_ctr = 0;

static void make_random(unsigned char *out, size_t n, const char *label) {
    unsigned char in[24], h[32];
    uint64_t tb = timebase();
    uint32_t c = ++g_ctr;
    size_t i;
    memcpy(in, &tb, 8);
    put_be32(in + 8, c);
    memset(in + 12, 0, 12);
    for (i = 0; label[i] && i < 12; i++) in[12 + i] = (unsigned char)label[i];
    sha256(in, sizeof(in), h, 0);
    memcpy(out, h, n);
}

/* ------------------------------------------------------------------ */
/* AES-128-GCM (PolarSSL)                                              */
/* ------------------------------------------------------------------ */
static int gcm_seal(const unsigned char *key, const unsigned char *iv, const unsigned char *aad,
                    size_t aad_len, const unsigned char *in, size_t len, unsigned char *out,
                    unsigned char *tag) {
    gcm_context ctx;
    int r;
    gcm_init(&ctx, POLARSSL_CIPHER_ID_AES, key, 128);
    r = gcm_crypt_and_tag(&ctx, GCM_ENCRYPT, len, iv, IV_LEN, aad, aad_len, in, out, TAG_LEN, tag);
    gcm_free(&ctx);
    return r;
}

static int gcm_open(const unsigned char *key, const unsigned char *iv, const unsigned char *aad,
                    size_t aad_len, const unsigned char *tag, const unsigned char *in, size_t len,
                    unsigned char *out) {
    gcm_context ctx;
    int r;
    gcm_init(&ctx, POLARSSL_CIPHER_ID_AES, key, 128);
    r = gcm_auth_decrypt(&ctx, len, iv, IV_LEN, aad, aad_len, tag, TAG_LEN, in, out);
    gcm_free(&ctx);
    return r;
}

/* ------------------------------------------------------------------ */
/* Tramas 6699                                                         */
/* ------------------------------------------------------------------ */
static int build_frame(unsigned char *out, size_t cap, uint32_t seq, uint32_t cmd,
                       const unsigned char *key, const unsigned char *plain, size_t plen) {
    size_t body = IV_LEN + plen + TAG_LEN;
    size_t total = HDR_LEN + body + TAIL_LEN;
    if (total > cap) return -1;

    out[0] = 0x00; out[1] = 0x00; out[2] = 0x66; out[3] = 0x99;
    out[4] = 0x00; out[5] = 0x00;
    put_be32(out + 6, seq);
    put_be32(out + 10, cmd);
    put_be32(out + 14, (uint32_t)body);

    make_random(out + HDR_LEN, IV_LEN, "iv"); /* IV distinto por trama */

    if (gcm_seal(key, out + HDR_LEN, out + 4, 14, plain, plen, out + HDR_LEN + IV_LEN,
                 out + HDR_LEN + IV_LEN + plen) != 0)
        return -2;

    out[total - 4] = 0x00; out[total - 3] = 0x00; out[total - 2] = 0x99; out[total - 1] = 0x66;
    return (int)total;
}

/* Valida y descifra una trama completa. Devuelve largo del plaintext o <0. */
static int open_frame(const unsigned char *f, size_t flen, const unsigned char *key,
                      unsigned char *plain, size_t cap, uint32_t *cmd_out, uint32_t *seq_out) {
    uint32_t body;
    size_t plen;
    if (flen < HDR_LEN + IV_LEN + TAG_LEN + TAIL_LEN) return -1;
    if (f[0] || f[1] || f[2] != 0x66 || f[3] != 0x99) return -2;
    body = get_be32(f + 14);
    if (flen != (size_t)HDR_LEN + body + TAIL_LEN || body < IV_LEN + TAG_LEN) return -3;
    if (f[flen - 4] || f[flen - 3] || f[flen - 2] != 0x99 || f[flen - 1] != 0x66) return -4;
    plen = body - IV_LEN - TAG_LEN;
    if (plen > cap) return -5;
    if (cmd_out) *cmd_out = get_be32(f + 10);
    if (seq_out) *seq_out = get_be32(f + 6);
    if (gcm_open(key, f + HDR_LEN, f + 4, 14, f + HDR_LEN + IV_LEN + plen, f + HDR_LEN + IV_LEN,
                 plen, plain) != 0)
        return -6; /* tag GCM invalido: clave incorrecta o trama corrupta */
    return (int)plen;
}

/* ------------------------------------------------------------------ */
/* Red: plazos propios con reloj + poll(); no dependemos de SO_RCVTIMEO */
/* ------------------------------------------------------------------ */
typedef enum { ST_OK = 0, ST_NOSOCK, ST_CONN_TIMEOUT, ST_CONN_ERR, ST_PROTO } stage_t;

static int g_poll_ok = 1;            /* se pone en 0 si poll() no funciona en esta consola */
static unsigned g_rx_ms = RX_FIRST_MS;
static int g_net_err = 0;            /* ultimo errno de red (0 = la lampara cerro la conexion) */

static int errno_fatal_rx(int e) {
    return e == ECONNRESET || e == ECONNABORTED || e == ENOTCONN || e == EPIPE || e == EBADF ||
           e == ENOTSOCK;
}
static int errno_would_block(int e) {
    return e == EAGAIN || e == EWOULDBLOCK || e == EINTR || e == ENOBUFS;
}
static int errno_in_progress(int e) {
    return e == EINPROGRESS || e == EALREADY || e == EWOULDBLOCK || e == EAGAIN || e == EINTR;
}
/* errores que indican "uso incorrecto de la API", no un problema de red */
static int errno_api_misuse(int e) {
    return e == EINVAL || e == ENOSYS || e == ENOTSUP || e == EBADF || e == EFAULT ||
           e == EAFNOSUPPORT || e == EPERM || e == EOPNOTSUPP;
}

static const char *net_err_txt(void) {
    if (g_net_err == 0) return "la lampara cerro la conexion";
    if (g_net_err == ETIMEDOUT) return "plazo vencido sin respuesta";
    return "error de red";
}

static int set_nonblock(int s, int on) {
#ifdef SO_NBIO
    int v = on ? 1 : 0;
    return setsockopt(s, SOL_SOCKET, SO_NBIO, &v, sizeof(v));
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(s, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
#endif
}

/* >0 = listo (revents), 0 = todavia no, -1 = poll() no funciona */
static int wait_fd(int s, short ev) {
    struct pollfd p;
    int r;
#ifdef LAMP_TEST_NO_POLL
    (void)s; (void)ev;
    return -1;
#endif
    p.fd = s;
    p.events = ev;
    p.revents = 0;
    r = poll(&p, 1, 0); /* timeout 0: la espera la hacemos nosotros con usleep */
    if (r < 0) return -1;
    if (r == 0) return 0;
    return p.revents ? p.revents : 1;
}

/* Conecta. nonblock=1: conexion no bloqueante con plazo CONNECT_MS (no se cuelga si la
 * lampara no esta). nonblock=0: connect() bloqueante clasico. */
static stage_t do_connect(int s, struct sockaddr_in *a, int nonblock, int *err) {
    uint64_t deadline;
    int r, e;
    *err = 0;
#ifdef LAMP_TEST_NB_BROKEN
    if (nonblock) { *err = EINVAL; return ST_CONN_ERR; }
#endif
    if (nonblock && set_nonblock(s, 1) != 0) {
        lg("aviso: SO_NBIO fallo (errno=%d): se conecta en modo bloqueante", errno);
        nonblock = 0;
    }
    r = connect(s, (struct sockaddr *)a, sizeof(*a));
    if (r == 0) return ST_OK;
    e = errno;
    if (e == EISCONN) return ST_OK;
    if (!nonblock || !errno_in_progress(e)) { *err = e; return ST_CONN_ERR; }

    deadline = timebase() + (uint64_t)CONNECT_MS * TB_PER_MS;
    for (;;) {
        int w = wait_fd(s, POLLOUT);
        if (w > 0) {
            int so = 0;
            socklen_t sl = sizeof(so);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so, &sl) != 0) so = 0;
            if (so) { *err = so; return ST_CONN_ERR; }
            if (w & POLLOUT) return ST_OK;
            if (w & (POLLERR | POLLHUP | POLLNVAL)) { *err = ECONNREFUSED; return ST_CONN_ERR; }
        } else if (w < 0) {
            /* poll() no funciona: sondear repitiendo connect() (EISCONN = ya conectado) */
            if (g_poll_ok) { g_poll_ok = 0; lg("aviso: poll() no funciona; se sondea con connect()"); }
            r = connect(s, (struct sockaddr *)a, sizeof(*a));
            e = errno;
            if (r == 0 || e == EISCONN) return ST_OK;
            if (!errno_in_progress(e)) { *err = e; return ST_CONN_ERR; }
        }
        if (timebase() > deadline) { *err = ETIMEDOUT; return ST_CONN_TIMEOUT; }
        usleep(10000);
    }
}

static int send_all(int s, const unsigned char *b, size_t n) {
    size_t sent = 0;
    uint64_t deadline = timebase() + (uint64_t)2000 * TB_PER_MS;
    while (sent < n) {
        int r = send(s, b + sent, n - sent, 0);
        if (r > 0) { sent += (size_t)r; continue; }
        g_net_err = (r < 0) ? errno : 0;
        if (r < 0 && errno_would_block(g_net_err) && timebase() < deadline) { usleep(5000); continue; }
        return -1;
    }
    return 0;
}

static int recv_all(int s, unsigned char *b, size_t n) {
    size_t got = 0;
    uint64_t deadline = timebase() + (uint64_t)g_rx_ms * TB_PER_MS;
    while (got < n) {
        int r, e;
        if (g_poll_ok) {
            int w = wait_fd(s, POLLIN);
            if (w < 0) { g_poll_ok = 0; lg("aviso: poll() no funciona; se usa recv() directo"); continue; }
            if (w == 0) {
                if (timebase() > deadline) { g_net_err = ETIMEDOUT; return -1; }
                usleep(5000);
                continue;
            }
        }
        r = recv(s, b + got, n - got, 0);
        if (r > 0) { got += (size_t)r; continue; }
        if (r == 0) { g_net_err = 0; return -1; } /* la lampara cerro la conexion */
        e = errno;
        g_net_err = e;
        if (errno_fatal_rx(e)) return -1;
        if (timebase() > deadline) { g_net_err = ETIMEDOUT; return -1; }
        usleep(5000);
    }
    return 0;
}

/* Lee exactamente una trama 6699. Devuelve su largo o <0. */
static int recv_frame(int s, unsigned char *buf, size_t cap) {
    uint32_t body;
    size_t total;
    if (recv_all(s, buf, HDR_LEN) != 0) return -1;
    if (buf[0] || buf[1] || buf[2] != 0x66 || buf[3] != 0x99) return -2;
    body = get_be32(buf + 14);
    total = HDR_LEN + (size_t)body + TAIL_LEN;
    if (body > 4096 || total > cap) return -3;
    if (recv_all(s, buf + HDR_LEN, body + TAIL_LEN) != 0) return -1;
    return (int)total;
}

/* Texto JSON dentro de un plaintext recibido (la lampara antepone retcode de 4 bytes). */
static const char *frame_text(const unsigned char *plain, int pl) {
    if (pl > 4 && plain[0] != '{') return (const char *)plain + 4;
    return (const char *)plain;
}

/* Lee el DP 20 (encendido) de un JSON de estado: 1 / 0 / -1 si no aparece. */
static int parse_dp20(const char *t) {
    const char *p = strstr(t, "\"20\":");
    if (!p) return -1;
    p += 5;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return -1;
}

/* ------------------------------------------------------------------ */
/* Una conexion completa: handshake v3.5 + (consulta) + comando        */
/* Devuelve 0 = fallo, 1 = enviado, 2 = enviado y confirmado           */
/* ------------------------------------------------------------------ */
typedef struct { int nb_connect; int query; } plan_t;
typedef struct { int real; int confirm; int applied; stage_t stage; int err; } outcome_t;

static int tuya_run(const char *dps_fixed, int saved, int known_real, plan_t plan, outcome_t *out) {
    static const unsigned char *key = (const unsigned char *)LAMP_KEY;
    unsigned char client_nonce[16], server_nonce[16], sess_key[16];
    unsigned char frame[MAX_FRAME], plain[MAX_FRAME], tmp[16];
    unsigned char hm[32], srv_hmac[32];
    struct sockaddr_in addr;
    int sock, n, i, result = 0, got_resp = 0, real = known_real, confirm = -1, applied = -1;
    uint32_t seq = 3;
    char dpsbuf[96];
    const char *dps_body = dps_fixed;
    uint32_t cmd = 0;
    stage_t st;
    int cerr = 0;
    unsigned a, b, c, d;

    out->real = -1; out->confirm = -1; out->applied = -1; out->stage = ST_PROTO; out->err = 0;
    g_rx_ms = RX_FIRST_MS;

    lg("Peticion: %s | %s:%d", dps_fixed ? dps_fixed : "toggle", LAMP_IP, LAMP_PORT);

    if (sscanf(LAMP_IP, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 || a > 255 || b > 255 || c > 255 || d > 255) {
        lg("ERROR: LAMP_IP invalida: \"%s\"", LAMP_IP);
        out->stage = ST_NOSOCK;
        return 0;
    }

    sock = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        lg("ERROR: socket() fallo (ret=%d errno=%d) - ¿netInitialize fallo?", sock, errno);
        out->stage = ST_NOSOCK; out->err = errno;
        return 0;
    }

    memset(&addr, 0, sizeof(addr));
#ifdef LAMP_PS3
    addr.sin_len = sizeof(addr); /* OBLIGATORIO en la PS3 (pila BSD): con sin_len=0 connect() falla */
#endif
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LAMP_PORT);
    addr.sin_addr.s_addr = htonl((a << 24) | (b << 16) | (c << 8) | d);
    lg("Destino: %u.%u.%u.%u:%d (sin_len=%u)", a, b, c, d, LAMP_PORT,
#ifdef LAMP_PS3
       (unsigned)addr.sin_len
#else
       0u
#endif
    );

    st = do_connect(sock, &addr, plan.nb_connect, &cerr);
    if (st != ST_OK) {
        lg("ERROR: connect() %s (errno/so_error=%d) - lampara apagada, IP incorrecta o la bombilla ya tiene su conexion ocupada (cerra index.py y la app Tuya)",
           st == ST_CONN_TIMEOUT ? "sin respuesta (plazo vencido)" : "fallo", cerr);
        out->stage = st; out->err = cerr;
        goto done;
    }
    lg("TCP conectado");
    set_nonblock(sock, 1); /* I/O sin bloqueo: los plazos los controla recv_all/send_all */

    /* ---- Paso 1: cmd 0x03, client_nonce, clave = local_key ---- */
    make_random(client_nonce, 16, "nonce");
    n = build_frame(frame, sizeof(frame), 1, CMD_SESS_KEY_START, key, client_nonce, 16);
    if (n < 0) { lg("ERROR: build paso 1 (%d)", n); goto done; }
    lg_hex("TX paso1 (cmd 0x03)", frame, (size_t)n);
    if (send_all(sock, frame, (size_t)n) != 0) { lg("ERROR: send paso 1 (%s, errno=%d)", net_err_txt(), g_net_err); goto done; }

    /* ---- Paso 2: respuesta cmd 0x04 ---- */
    for (i = 0; i < 4; i++) {
        int pl;
        n = recv_frame(sock, frame, sizeof(frame));
        if (n < 0) {
            lg("ERROR: sin respuesta valida al paso 1 (recv_frame=%d: %s, errno=%d)", n, net_err_txt(), g_net_err);
            goto done;
        }
        lg_hex("RX", frame, (size_t)n);
        pl = open_frame(frame, (size_t)n, key, plain, sizeof(plain), &cmd, NULL);
        if (pl < 0) {
            lg("ERROR: trama RX no autentica con local_key (open_frame=%d) -> local_key incorrecta", pl);
            goto done;
        }
        if (cmd != CMD_SESS_KEY_RESP) {
            lg("trama cmd=0x%02x ignorada mientras espero 0x04", (unsigned)cmd);
            continue;
        }
        /* La lampara antepone retcode de 4 bytes: retcode(4) + nonce(16) + hmac(32) = 52. */
        {
            const unsigned char *p = plain;
            if (pl == 52) p += 4;
            else if (pl != 48) { lg("ERROR: largo inesperado de paso 2: %d", pl); goto done; }
            memcpy(server_nonce, p, 16);
            sha256_hmac(key, 16, client_nonce, 16, hm, 0);
            if (memcmp(hm, p + 16, 32) != 0) {
                lg("ERROR: HMAC del dispositivo no coincide -> local_key incorrecta");
                goto done;
            }
        }
        break;
    }
    if (i == 4) { lg("ERROR: no llego cmd 0x04"); goto done; }
    lg("Paso 2 OK: HMAC del dispositivo verificado (la local_key es correcta)");

    /* ---- Paso 3: cmd 0x05 con HMAC(server_nonce), TODAVIA con local_key ---- */
    sha256_hmac(key, 16, server_nonce, 16, srv_hmac, 0);
    n = build_frame(frame, sizeof(frame), 2, CMD_SESS_KEY_FINISH, key, srv_hmac, 32);
    if (n < 0) { lg("ERROR: build paso 3 (%d)", n); goto done; }
    lg_hex("TX paso3 (cmd 0x05)", frame, (size_t)n);
    if (send_all(sock, frame, (size_t)n) != 0) { lg("ERROR: send paso 3 (%s)", net_err_txt()); goto done; }

    /* ---- Clave de sesion: GCM(local_key, iv=client_nonce[0:12]) de (cn ^ sn), solo ciphertext ---- */
    for (i = 0; i < 16; i++) tmp[i] = client_nonce[i] ^ server_nonce[i];
    if (gcm_seal(key, client_nonce, NULL, 0, tmp, 16, sess_key, hm) != 0) {
        lg("ERROR: derivando clave de sesion");
        goto done;
    }
    lg("Clave de sesion derivada");

    /* ---- Consulta del estado REAL (cmd 0x10, payload "{}", sin cabecera 3.5) ---- */
    if (plan.query) {
        int q_ok = 0;
        n = build_frame(frame, sizeof(frame), seq++, CMD_DP_QUERY_NEW, sess_key,
                        (const unsigned char *)"{}", 2);
        if (n < 0 || send_all(sock, frame, (size_t)n) != 0) {
            lg("aviso: no pude enviar la consulta de estado (%s)", net_err_txt());
            goto done;
        }
        lg_hex("TX consulta (cmd 0x10)", frame, (size_t)n);
        for (i = 0; i < 4; i++) {
            int pl, v;
            n = recv_frame(sock, frame, sizeof(frame));
            if (n < 0) { lg("sin respuesta de estado (recv_frame=%d: %s)", n, net_err_txt()); break; }
            pl = open_frame(frame, (size_t)n, sess_key, plain, sizeof(plain) - 1, &cmd, NULL);
            if (pl < 0) { lg("RX no autentica con clave de sesion (%d)", pl); continue; }
            plain[pl] = 0;
            lg("RX cmd=0x%02x texto: %s", (unsigned)cmd, frame_text(plain, pl));
            v = parse_dp20(frame_text(plain, pl));
            if (v >= 0) real = v;
            if (cmd == CMD_DP_QUERY_NEW) { q_ok = 1; break; }
        }
        if (!q_ok) {
            /* Sin respuesta: la conexion probablemente murio. Se aborta para reintentar sin consulta. */
            lg("la lampara no respondio a la consulta de estado -> se reintenta sin consulta");
            out->real = real;
            goto done;
        }
    }
    out->real = real;
    if (!dps_fixed) {
        int base = (real >= 0) ? real : saved;
        applied = base ? 0 : 1;
        snprintf(dpsbuf, sizeof(dpsbuf), "\"20\":%s", applied ? "true" : "false");
        dps_body = dpsbuf;
        lg("Estado lampara: %s | guardado: %d | -> %s",
           real >= 0 ? (real ? "ENCENDIDA (real)" : "APAGADA (real)") : "desconocido", saved,
           applied ? "ENCENDER" : "APAGAR");
    }
    out->applied = applied;

    /* ---- Paso 4: cmd 0x0D con el DP, cifrado con la clave de sesion ---- */
    {
        char json[256];
        unsigned char body[15 + 256];
        int jlen;
        unsigned long t = (unsigned long)time(NULL);
        if (t < 1600000000UL) t = 1700000000UL; /* RTC sin fecha: la lampara no lo valida */
        jlen = snprintf(json, sizeof(json),
                        "{\"protocol\":5,\"t\":%lu,\"data\":{\"dps\":{%s}}}", t, dps_body);
        if (jlen < 0 || jlen >= (int)sizeof(json)) { lg("ERROR: JSON demasiado largo"); goto done; }
        memset(body, 0, 15);
        memcpy(body, "3.5", 3);
        memcpy(body + 15, json, (size_t)jlen);
        lg("JSON: %s", json);
        n = build_frame(frame, sizeof(frame), seq++, CMD_CONTROL_NEW, sess_key, body, 15 + (size_t)jlen);
        if (n < 0) { lg("ERROR: build comando (%d)", n); goto done; }
        lg_hex("TX comando (cmd 0x0D)", frame, (size_t)n);
        if (send_all(sock, frame, (size_t)n) != 0) { lg("ERROR: send comando (%s)", net_err_txt()); goto done; }
        result = 1;
        out->stage = ST_OK;
        lg("Comando enviado");
    }

    /* ---- Respuesta: ack (0x0D) y/o push de estado (0x08). Tras la primera, espera poco. ---- */
    for (i = 0; i < 3; i++) {
        int pl, v;
        n = recv_frame(sock, frame, sizeof(frame));
        if (n < 0) { lg("sin mas respuestas (%s)", net_err_txt()); break; }
        lg_hex("RX", frame, (size_t)n);
        pl = open_frame(frame, (size_t)n, sess_key, plain, sizeof(plain) - 1, &cmd, NULL);
        if (pl < 0) { lg("RX no autentica con clave de sesion (%d)", pl); continue; }
        plain[pl] = 0;
        lg("RX cmd=0x%02x texto: %s", (unsigned)cmd, frame_text(plain, pl));
        got_resp = 1;
        v = parse_dp20(frame_text(plain, pl));
        if (v >= 0) { confirm = v; break; }
        g_rx_ms = RX_PUSH_MS; /* ya hubo respuesta: no esperar de mas por el push */
    }
    if (got_resp) result = 2;
    out->confirm = confirm;

done:
    shutdown(sock, SHUT_RDWR);
    close(sock);
    return result;
}

/* ------------------------------------------------------------------ */
/* Modos (JSON de "dps" exactamente como en index.py)                  */
/* ------------------------------------------------------------------ */
typedef struct {
    const char *name;
    const char *dps;
    int new_state; /* estado a guardar tras enviar; -1 = no cambia */
} modo_t;

static const modo_t MODOS[] = {
    {"rojo",     "\"20\":true,\"21\":\"colour\",\"24\":\"000003e803e8\"", 1},
    {"verde",    "\"20\":true,\"21\":\"colour\",\"24\":\"007803e803e8\"", 1},
    {"celeste",  "\"20\":true,\"21\":\"colour\",\"24\":\"00b403e803e8\"", 1},
    {"azul",     "\"20\":true,\"21\":\"colour\",\"24\":\"00f003e803e8\"", 1},
    {"violeta",  "\"20\":true,\"21\":\"colour\",\"24\":\"011d03e803e8\"", 1},
    {"blanco",   "\"20\":true,\"21\":\"white\",\"22\":1000,\"23\":500", 1},
    {"brillo20", "\"22\":200", -1},
    {"brillo100", "\"22\":1000", -1},
    {"prender",  "\"20\":true", 1},
    {"apagar",   "\"20\":false", 0},
};
#define N_MODOS (sizeof(MODOS) / sizeof(MODOS[0]))

/* "/play.ps3/.../EBOOT.BIN?Rojo" -> "rojo" (minusculas, solo letras/digitos tras el ultimo '?') */
static void normalizar(char *dst, size_t cap, const char *src) {
    const char *q = strrchr(src, '?');
    size_t n = 0;
    if (q) src = q + 1;
    for (; *src && n + 1 < cap; src++) {
        char c = *src;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) dst[n++] = c;
    }
    dst[n] = 0;
}

/* ------------------------------------------------------------------ */
/* Estado + XML del XMB                                                */
/* ------------------------------------------------------------------ */
static int leer_estado(void) {
    int estado = 0;
    FILE *f = fopen(STATE_FILE, "r");
    if (f) {
        if (fscanf(f, "%d", &estado) != 1) estado = 0;
        fclose(f);
    }
    return estado ? 1 : 0;
}

static void guardar_estado(int estado) {
    FILE *f = fopen(STATE_FILE, "w");
    if (!f) { lg("ERROR: no pude escribir %s", STATE_FILE); return; }
    fprintf(f, "%d", estado);
    fclose(f);
}

#define EBOOT_URL "/play.ps3/dev_hdd0/game/LAMP00001/USRDIR/EBOOT.BIN"
#define ICON_ON   "/dev_hdd0/game/LAMP00001/USRDIR/lamp_on.png"
#define ICON_OFF  "/dev_hdd0/game/LAMP00001/USRDIR/lamp_off.png"

static void xml_item(FILE *f, const char *key, const char *icon, const char *titulo,
                     const char *info, const char *arg) {
    fprintf(f,
        "      <Table key=\"%s\">\n"
        "        <Pair key=\"icon\"><String>%s</String></Pair>\n"
        "        <Pair key=\"title\"><String>%s</String></Pair>\n"
        "        <Pair key=\"info\"><String>%s</String></Pair>\n"
        "        <Pair key=\"module_name\"><String>webftp_server</String></Pair>\n"
        "        <Pair key=\"module_action\"><String>" EBOOT_URL "?%s</String></Pair>\n"
        "      </Table>\n", key, icon, titulo, info, arg);
}

static void xml_query(FILE *f, const char *key) {
    fprintf(f, "      <Query class=\"type:x-xmb/folder-pixmap\" key=\"%s\" attr=\"%s\"/>\n", key, key);
}

/* seg_lampara = carpeta "Control de Lampara"; seg_items = su contenido.
 * Solo el primer item (Prender/Apagar) depende del estado; el resto es fijo. */
static void actualizar_xml_xmb(int encendida) {
    static const char *K[][4] = { /* key, titulo, info, arg */
        {"lamp_gaming",  "Modo Gaming (Violeta)", "Color violeta al 100%",    "violeta"},
        {"lamp_rojo",    "Rojo",                  "Color rojo",               "rojo"},
        {"lamp_azul",    "Azul",                  "Color azul",               "azul"},
        {"lamp_celeste", "Celeste",               "Color celeste",            "celeste"},
        {"lamp_verde",   "Verde",                 "Color verde",              "verde"},
        {"lamp_blanco",  "Blanco Normal",         "Blanco neutro al 100%",    "blanco"},
        {"lamp_b20",     "Brillo 20%",            "Baja el brillo al 20%",    "brillo20"},
        {"lamp_b100",    "Brillo 100%",           "Sube el brillo al 100%",   "brillo100"},
    };
    size_t i;
    FILE *f = fopen(XML_FILE, "w");
    if (!f) { lg("ERROR: no pude escribir %s", XML_FILE); return; }

    fprintf(f, "<XMBML version=\"1.0\">\n");

    fprintf(f,
        "  <View id=\"seg_lampara\">\n"
        "    <Attributes>\n"
        "      <Table key=\"lamp_folder\">\n"
        "        <Pair key=\"icon\"><String>%s</String></Pair>\n"
        "        <Pair key=\"title\"><String>Control de Lampara</String></Pair>\n"
        "        <Pair key=\"info\"><String>%s</String></Pair>\n"
        "        <Pair key=\"str_noitem\"><String>msg_error_no_content</String></Pair>\n"
        "      </Table>\n"
        "    </Attributes>\n"
        "    <Items>\n"
        "      <Query class=\"type:x-xmb/folder-pixmap\" key=\"lamp_folder\" attr=\"lamp_folder\" src=\"#seg_items\"/>\n"
        "    </Items>\n"
        "  </View>\n",
        encendida ? ICON_ON : ICON_OFF,
        encendida ? "Estado: Encendida" : "Estado: Apagada");

    fprintf(f, "  <View id=\"seg_items\">\n    <Attributes>\n");
    xml_item(f, "lamp_toggle", encendida ? ICON_ON : ICON_OFF,
             encendida ? "Apagar Lampara" : "Prender Lampara",
             encendida ? "Estado: Encendida (Pulsa X para apagar)" : "Estado: Apagada (Pulsa X para prender)",
             "toggle");
    for (i = 0; i < sizeof(K) / sizeof(K[0]); i++)
        xml_item(f, K[i][0], ICON_ON, K[i][1], K[i][2], K[i][3]);
    fprintf(f, "    </Attributes>\n    <Items>\n");
    xml_query(f, "lamp_toggle");
    for (i = 0; i < sizeof(K) / sizeof(K[0]); i++) xml_query(f, K[i][0]);
    fprintf(f, "    </Items>\n  </View>\n</XMBML>\n");

    fclose(f);
    lg("XML actualizado: \"%s\"", encendida ? "Apagar Lampara" : "Prender Lampara");
}

/* argv[1] (webMAN: ...EBOOT.BIN?rojo) -> si no hay, lampara_cmd.txt (se borra) -> "toggle" */
static void obtener_comando(int argc, char *argv[], char *cmd, size_t cap) {
    int i;
    cmd[0] = 0;
    lg("argc=%d", argc);
    for (i = 0; i < argc && i < 6; i++) lg("argv[%d]=\"%s\"", i, argv[i] ? argv[i] : "(null)");
    if (argc > 1 && argv[1]) normalizar(cmd, cap, argv[1]);
    if (!cmd[0]) {
        FILE *f = fopen(CMD_FILE, "r");
        if (f) {
            char raw[64] = {0};
            if (fgets(raw, sizeof(raw), f)) normalizar(cmd, cap, raw);
            fclose(f);
            remove(CMD_FILE);
            if (cmd[0]) lg("comando tomado de %s", CMD_FILE);
        }
    }
    if (!cmd[0]) strcpy(cmd, "toggle");
}

int main(int argc, char *argv[]) {
    char cmd[32];
    int actual, nuevo = -1, r = 0, att, final_estado, real = -1, confirm = -1, applied = -1;
    int es_toggle = 0;
    size_t i;
    const modo_t *m = NULL;
    const char *dps = NULL;

    g_t0 = timebase();
    g_logs[0] = open_log(LOG_FILE);
    g_logs[1] = open_log(LOG_FILE2);
    g_logs[2] = open_log(LOG_FILE3);
    lg("=== LamparaPS3 build %s %s ===", __DATE__, __TIME__);
    lg("logs abiertos: xmlhost=%d tmp=%d usb=%d", g_logs[0] != NULL, g_logs[1] != NULL, g_logs[2] != NULL);

    actual = leer_estado();
    final_estado = actual;
    obtener_comando(argc, argv, cmd, sizeof(cmd));
    lg("Comando: \"%s\" | estado guardado: %d", cmd, actual);

    if (strcmp(cmd, "toggle") == 0) {
        es_toggle = 1;
    } else {
        for (i = 0; i < N_MODOS; i++)
            if (strcmp(cmd, MODOS[i].name) == 0) m = &MODOS[i];
        if (m) { dps = m->dps; nuevo = m->new_state; }
        else lg("ERROR: comando desconocido \"%s\" - no se envia nada", cmd);
    }

    if (es_toggle || dps) {
        /* Plan de intentos (otras formas de hablar con la lampara si una falla):
         *   1) conexion no bloqueante + consulta del estado real
         *   2) conexion no bloqueante, sin consulta (por si la lampara no soporta la consulta)
         *   3) connect() bloqueante clasico, sin consulta (por si SO_NBIO/poll no funcionan) */
        static const plan_t PLAN[3] = { {1, 1}, {1, 0}, {0, 0} };
        int netret = netInitialize();
        lg("netInitialize() = %d", netret);
        att = 0;
        while (att < 3) {
            outcome_t o;
            lg("--- intento %d/3: conexion %s, consulta de estado %s ---", att + 1,
               PLAN[att].nb_connect ? "no bloqueante" : "bloqueante", PLAN[att].query ? "si" : "no");
            r = tuya_run(dps, actual, real, PLAN[att], &o);
            if (o.real >= 0) real = o.real;
            if (o.confirm >= 0) confirm = o.confirm;
            if (o.applied >= 0) applied = o.applied;
            if (r >= 1) break;
            lg("Intento %d fallo (etapa=%d errno=%d)", att + 1, (int)o.stage, o.err);
            if (o.stage == ST_CONN_TIMEOUT || o.stage == ST_NOSOCK) {
                lg("La lampara no esta alcanzable (o la configuracion es invalida): no se reintenta");
                break;
            }
            if (o.stage == ST_CONN_ERR && PLAN[att].nb_connect && errno_api_misuse(o.err)) att = 2;
            else att++;
            usleep(300000);
        }
        netDeinitialize();
        if (es_toggle) nuevo = applied;
        if (r >= 1) {
            if (confirm >= 0) final_estado = confirm;      /* lo que informo la lampara */
            else if (nuevo >= 0) final_estado = nuevo;      /* lo que ordenamos */
            else if (real >= 0) final_estado = real;
            guardar_estado(final_estado);
            lg("RESULTADO: comando enviado%s. Estado final = %d", r == 2 ? " y confirmado por la lampara" : " (sin confirmacion)", final_estado);
        } else {
            if (real >= 0) { final_estado = real; guardar_estado(real); }
            lg("RESULTADO: FALLO. Estado = %d", final_estado);
        }
    }

    actualizar_xml_xmb(final_estado);
    lg("=== fin ===");
    { int k; for (k = 0; k < 3; k++) if (g_logs[k]) fclose(g_logs[k]); }

    sysProcessExit(0);
    return 0;
}

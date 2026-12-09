#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/process.h>
#include <net/net.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include "config.h"

#define STATE_FILE "/dev_hdd0/xmlhost/lampara_estado.txt"
#define XML_FILE   "/dev_hdd0/xmlhost/lampara.xml"

int obtener_y_alternar_estado(void) {
    int estado = 0;
    FILE *f = fopen(STATE_FILE, "r");
    if (f) {
        fscanf(f, "%d", &estado);
        fclose(f);
    }
    int nuevo_estado = (estado == 0) ? 1 : 0;
    f = fopen(STATE_FILE, "w");
    if (f) {
        fprintf(f, "%d", nuevo_estado);
        fclose(f);
    }
    return nuevo_estado;
}

void actualizar_xml_xmb(int encendida) {
    FILE *f = fopen(XML_FILE, "w");
    if (!f) return;

    const char *titulo = encendida ? "Apagar Lampara" : "Prender Lampara";
    const char *info   = encendida ? "Estado: Encendida (Pulsa X para apagar)" : "Estado: Apagada (Pulsa X para prender)";
    const char *icono  = encendida ? "/dev_hdd0/game/LAMP00001/USRDIR/lamp_on.png"
                                   : "/dev_hdd0/game/LAMP00001/USRDIR/lamp_off.png";

    fprintf(f,
        "<XMBML version=\"1.0\">\n"
        "  <View id=\"seg_lampara\">\n"
        "    <Attributes>\n"
        "      <Table key=\"toggle_lamp\">\n"
        "        <Pair key=\"icon\"><String>%s</String></Pair>\n"
        "        <Pair key=\"title\"><String>%s</String></Pair>\n"
        "        <Pair key=\"info\"><String>%s</String></Pair>\n"
        "        <Pair key=\"module_name\"><String>webftp_server</String></Pair>\n"
        "        <Pair key=\"module_action\"><String>/play.ps3/dev_hdd0/game/LAMP00001/USRDIR/EBOOT.BIN</String></Pair>\n"
        "      </Table>\n"
        "    </Attributes>\n"
        "    <Items>\n"
        "      <Query class=\"type:x-xmb/folder-pixmap\" key=\"toggle_lamp\" attr=\"toggle_lamp\"/>\n"
        "    </Items>\n"
        "  </View>\n"
        "</XMBML>\n",
        icono, titulo, info);
    fclose(f);
}

void enviar_comando_tuya_v35(int encender) {
    netInitialize();

    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        netDeinitialize();
        return;
    }

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(6668);
    inet_pton(AF_INET, LAMP_IP, &addr.sin_addr);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        unsigned char client_nonce[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        unsigned char iv[12] = {0,1,2,3,4,5,6,7,8,9,10,11};
        unsigned char ciphertext[16], tag[16];

        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, (const unsigned char *)LAMP_KEY, 128);

        unsigned char hdr[18] = {
            0x00, 0x00, 0x66, 0x99, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x03,
            0x00, 0x00, 0x00, 0x2C
        };

        mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 16, iv, 12,
                                  hdr + 4, 14, client_nonce, ciphertext, 16, tag);

        unsigned char pkt1[66];
        memcpy(pkt1, hdr, 18);
        memcpy(pkt1 + 18, iv, 12);
        memcpy(pkt1 + 30, ciphertext, 16);
        memcpy(pkt1 + 46, tag, 16);
        pkt1[62] = 0x00; pkt1[63] = 0x00; pkt1[64] = 0x99; pkt1[65] = 0x66;

        send(sock, pkt1, sizeof(pkt1), 0);

        unsigned char resp[128];
        int rlen = recv(sock, resp, sizeof(resp), 0);

        if (rlen >= 66) {
            unsigned char server_nonce[16], rtag[16];
            mbedtls_gcm_auth_decrypt(&gcm, 16, resp + 18, 12, resp + 4, 14,
                                     resp + 46, 16, resp + 30, server_nonce, rtag);

            unsigned char xored[16], hmac_out[32], session_key[16];
            for (int i = 0; i < 16; i++) xored[i] = client_nonce[i] ^ server_nonce[i];
            mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                            (const unsigned char *)LAMP_KEY, 16, xored, 16, hmac_out);
            memcpy(session_key, hmac_out, 16);

            unsigned char srv_hmac[32];
            mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                            (const unsigned char *)LAMP_KEY, 16, server_nonce, 16, srv_hmac);

            mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, session_key, 128);
            unsigned char hdr2[18] = {
                0x00, 0x00, 0x66, 0x99, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02,
                0x00, 0x00, 0x00, 0x05,
                0x00, 0x00, 0x00, 0x3C
            };
            unsigned char enc_hmac[32], tag2[16], pkt2[82];
            mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 32, iv, 12,
                                      hdr2 + 4, 14, srv_hmac, enc_hmac, 16, tag2);
            memcpy(pkt2, hdr2, 18);
            memcpy(pkt2 + 18, iv, 12);
            memcpy(pkt2 + 30, enc_hmac, 32);
            memcpy(pkt2 + 62, tag2, 16);
            pkt2[78] = 0x00; pkt2[79] = 0x00; pkt2[80] = 0x99; pkt2[81] = 0x66;
            send(sock, pkt2, sizeof(pkt2), 0);
            usleep(50000);

            char json_payload[128];
            snprintf(json_payload, sizeof(json_payload),
                     "{\"protocol\":5,\"t\":1700000000,\"data\":{\"dps\":{\"20\":%s}}}",
                     encender ? "true" : "false");

            int jlen = strlen(json_payload);
            int total_plain = 15 + jlen;
            unsigned char *plain = calloc(1, total_plain);
            memcpy(plain, "3.5", 3);
            memcpy(plain + 15, json_payload, jlen);

            int payload_len = 12 + total_plain + 16;
            unsigned char hdr3[18] = {
                0x00, 0x00, 0x66, 0x99, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x03,
                0x00, 0x00, 0x00, 0x0D,
                (payload_len >> 24) & 0xFF, (payload_len >> 16) & 0xFF,
                (payload_len >> 8) & 0xFF, payload_len & 0xFF
            };

            unsigned char *enc_cmd = malloc(total_plain);
            unsigned char tag3[16];
            mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, total_plain, iv, 12,
                                      hdr3 + 4, 14, plain, enc_cmd, 16, tag3);

            int pkt3_len = 18 + 12 + total_plain + 16 + 4;
            unsigned char *pkt3 = malloc(pkt3_len);
            memcpy(pkt3, hdr3, 18);
            memcpy(pkt3 + 18, iv, 12);
            memcpy(pkt3 + 30, enc_cmd, total_plain);
            memcpy(pkt3 + 30 + total_plain, tag3, 16);
            pkt3[pkt3_len - 4] = 0x00; pkt3[pkt3_len - 3] = 0x00;
            pkt3[pkt3_len - 2] = 0x99; pkt3[pkt3_len - 1] = 0x66;

            send(sock, pkt3, pkt3_len, 0);
            usleep(80000);

            free(plain);
            free(enc_cmd);
            free(pkt3);
        }
        mbedtls_gcm_free(&gcm);
    }

    close(sock);
    netDeinitialize();
}

int main(int argc, char *argv[]) {
    int nuevo_estado = obtener_y_alternar_estado();
    enviar_comando_tuya_v35(nuevo_estado);
    actualizar_xml_xmb(nuevo_estado);

    sysProcessExit(0);
    return 0;
}

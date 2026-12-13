/* Loopback-only synthetic screen. The fixture never reads the host display or forwards user input. */
#include <arpa/inet.h>
#include <rfb/rfb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static enum rfbNewClientAction opened(rfbClientPtr client) {
    (void)client;
    puts("CONNECTED");
    fflush(stdout);
    return RFB_CLIENT_ACCEPT;
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int port = atoi(argv[1]);
    if (port < 1024 || port > 65535) return 1;
    argc = 1;
    rfbScreenInfoPtr s = rfbGetScreen(&argc, argv, 160, 96, 8, 3, 4);
    if (!s) return 1;
    static unsigned char pixels[96][160][4];
    for (int y = 0; y < 96; ++y) {
        for (int x = 0; x < 160; ++x) {
            pixels[y][x][0] = x;
            pixels[y][x][1] = y;
            pixels[y][x][2] = 192;
        }
    }
    s->desktopName = "Temporary test screen";
    s->frameBuffer = (char*)pixels;
    s->autoPort = FALSE;
    s->port = port;
    s->listenInterface = htonl(INADDR_LOOPBACK);
    s->ipv6port = 0;
    s->httpPort = 0;
    s->udpPort = 0;
    s->newClientHook = opened;
    rfbInitServer(s);
    if (!rfbIsActive(s) || s->listenSock < 0) return 1;
    puts("READY");
    fflush(stdout);
    rfbRunEventLoop(s, 10000, FALSE);
    return 0;
}

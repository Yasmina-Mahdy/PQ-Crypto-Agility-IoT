CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -I./common

all: gateway server

gateway: gateway.c common/session_ctx.h common/protocol.h common/crypto_stubs.h common/net_utils.h
	$(CC) $(CFLAGS) -o gateway gateway.c

server: server.c common/session_ctx.h common/protocol.h common/crypto_stubs.h common/net_utils.h
	$(CC) $(CFLAGS) -o server server.c

clean:
	rm -f gateway server

.PHONY: all clean
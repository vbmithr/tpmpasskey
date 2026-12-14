CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra

fpprobe: fpprobe.c
	$(CC) $(CFLAGS) $< -o $@ $(shell pkg-config --cflags --libs libsystemd)

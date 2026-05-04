# Makefile for mysudo — consolidated sudo 1.9.13p2 reconstruction
# Target: macOS (Darwin) only

CC = cc
CFLAGS = -Wall -Wno-unused-function -Wno-unused-variable \
         -Wno-macro-redefined -Wno-missing-field-initializers \
         -I. -Iinclude -O2
LDFLAGS = -lpam -lbsm -lz

# Source files
SRCS = main.c \
       stubs.c \
       auth/tgetpass.c \
       auth/pam.c \
       exec/exec.c \
       exec/exec_pty.c \
       exec/exec_nopty.c \
       policy/sudoers.c \
       policy/parse.c \
       policy/env.c \
       policy/timestamp.c \
       util/event.c \
       util/util.c \
       util/json.c

OBJS = $(SRCS:.c=.o)
TARGET = mysudo

.PHONY: all clean count

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c include/sudo.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

count:
	@echo "=== Line counts ==="
	@wc -l $(SRCS) include/sudo.h
	@echo "=== File count ==="
	@echo "$$(echo $(SRCS) include/sudo.h | wc -w) files"

#pragma once
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#define PP_HTONL(x) ((((x) & 0xffUL) << 24) | (((x) & 0xff00UL) << 8) | \
                     (((x) & 0xff0000UL) >> 8) | (((x) & 0xff000000UL) >> 24))

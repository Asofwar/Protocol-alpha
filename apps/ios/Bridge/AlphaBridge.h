#ifndef PROTOCOL_ALPHA_IOS_BRIDGE_H
#define PROTOCOL_ALPHA_IOS_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * -1 on failure. Otherwise the caller owns two connected Unix sockets.
 * Upper 32 bits: control (SOCK_STREAM). Lower 32: raw IP (SOCK_DGRAM).
 * Close both descriptors exactly once. Closing control stops the tunnel.
 *
 * Frame each request and response with its uint32_t big-endian byte count
 * (1..65536). Write a UTF-8 TOML profile first. Read the JSON summary.
 * For validation only, close both sockets here. To edit, send 'U' and
 * a separate JSON settings frame. Read one TOML profile (contains keys!)
 * or a JSON error, then close both sockets. For a tunnel send 'S',
 * then 'T' (stats), 'E' (event), '4' or '6' (exit check), 'X' (stop).
 * Each command is a single ASCII byte in its own frame. Read the reply
 * before the next command. The IP socket has no framing or family prefix.
 */
int64_t alpha_ios_open(void);

#ifdef __cplusplus
}
#endif

#endif

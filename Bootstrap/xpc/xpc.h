#ifndef TS_BOOTSTRAP_XPC_SHIM_H
#define TS_BOOTSTRAP_XPC_SHIM_H

#include <stddef.h>

typedef void *xpc_object_t;
typedef void *xpc_connection_t;

extern xpc_object_t xpc_string_create(const char *string);

#endif

#ifndef PHP_PACKETBATCH_H
#define PHP_PACKETBATCH_H

#ifdef __cplusplus
extern "C" {
#endif
#include "php.h"

#define PHP_PACKETBATCH_VERSION "0.1.0"

extern zend_module_entry packetbatch_module_entry;
#define phpext_packetbatch_ptr &packetbatch_module_entry
#ifdef __cplusplus
}
#endif

#endif

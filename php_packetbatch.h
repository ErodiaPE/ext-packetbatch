#ifndef PHP_PACKETBATCH_H
#define PHP_PACKETBATCH_H

extern "C" {
#include "php.h"
}

#define PHP_PACKETBATCH_VERSION "0.1.0"

extern zend_module_entry packetbatch_module_entry;
#define phpext_packetbatch_ptr &packetbatch_module_entry

#endif

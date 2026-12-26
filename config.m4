PHP_ARG_ENABLE(packetbatch, whether to enable packetbatch support,
[  --enable-packetbatch          Enable packetbatch support])

if test "$PHP_PACKETBATCH" != "no"; then
  PHP_REQUIRE_CXX()
  PHP_ADD_LIBRARY(deflate, 1, PACKETBATCH_SHARED_LIBADD)
  PHP_ADD_LIBRARY(crypto, 1, PACKETBATCH_SHARED_LIBADD)
  PHP_ADD_LIBRARY(stdc++, 1, PACKETBATCH_SHARED_LIBADD)
  PHP_SUBST(PACKETBATCH_SHARED_LIBADD)
  PHP_NEW_EXTENSION(packetbatch, packetbatch.cpp, $ext_shared,, -std=c++17 -fno-strict-aliasing, yes)
fi

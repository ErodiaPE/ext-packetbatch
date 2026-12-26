PHP_ARG_ENABLE(packetbatch, whether to enable packetbatch support,
[  --enable-packetbatch          Enable packetbatch support])

if test "$PHP_PACKETBATCH" != "no"; then
  PHP_REQUIRE_CXX()
  PKG_CHECK_MODULES([LIBDEFLATE], [libdeflate])
  PHP_EVAL_LIBLINE($LIBDEFLATE_LIBS, PACKETBATCH_SHARED_LIBADD)
  PHP_EVAL_INCLINE($LIBDEFLATE_CFLAGS)
  PKG_CHECK_MODULES([OPENSSL_CRYPTO], [libcrypto])
  PHP_EVAL_LIBLINE($OPENSSL_CRYPTO_LIBS, PACKETBATCH_SHARED_LIBADD)
  PHP_EVAL_INCLINE($OPENSSL_CRYPTO_CFLAGS)
  PHP_SUBST(PACKETBATCH_SHARED_LIBADD)
  AC_DEFINE(HAVE_PACKETBATCH, 1, [Have packetbatch support])
  PHP_NEW_EXTENSION(packetbatch, packetbatch.cpp, $ext_shared,, -std=c++17 -fno-strict-aliasing -pthread, yes)
fi

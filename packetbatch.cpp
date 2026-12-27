#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <libdeflate.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

extern "C" {
#include "php.h"
#include "ext/standard/info.h"
#include "zend_exceptions.h"
}
#include "php_packetbatch.h"

#undef min // defined by the Windows headers
#undef max

namespace {

constexpr char TYPE_ZLIB = '\x00';
constexpr char TYPE_NONE = '\xff';
constexpr size_t KEY_BYTES = 32;
constexpr size_t IV_BYTES = 16;
constexpr size_t CHECKSUM_BYTES = 8;
constexpr size_t BYTES_PER_THREAD = 12 * 1024;
constexpr size_t MAX_THREADS = 4;
constexpr size_t MAX_CONTENT_MATCH_BYTES = 4 * 1024;
constexpr size_t MAX_CONTENT_MATCH_PACKETS = 64;

constexpr zend_long ERR_DECRYPT = 1;
constexpr zend_long ERR_EMPTY_PAYLOAD = 2;
constexpr zend_long ERR_COMPRESSION_TYPE = 3;
constexpr zend_long ERR_DECOMPRESS = 4;
constexpr zend_long ERR_HARD_LIMIT = 5;
constexpr zend_long ERR_BATCH_DECODE = 6;

struct DecodeError : public std::runtime_error {
	zend_long code;
	DecodeError(zend_long code, const std::string &msg) : std::runtime_error(msg), code(code) {}
};

std::string toHex(const unsigned char *data, size_t len) {
	static constexpr char HEX[] = "0123456789abcdef";
	std::string out(len * 2, '\0');
	for (size_t i = 0; i < len; ++i) {
		out[i * 2] = HEX[data[i] >> 4];
		out[i * 2 + 1] = HEX[data[i] & 0x0f];
	}
	return out;
}

ZEND_TLS libdeflate_decompressor *decompressor = nullptr;

template <auto Free>
struct Deleter {
	template <typename T>
	void operator()(T *value) const { Free(value); }
};
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, Deleter<EVP_CIPHER_CTX_free>>;
using DigestContext = std::unique_ptr<EVP_MD_CTX, Deleter<EVP_MD_CTX_free>>;
using CompressorPointer = std::unique_ptr<libdeflate_compressor, Deleter<libdeflate_free_compressor>>;

// AES-256-CTR followed by a truncated SHA-256 of counter, payload and key, as in pocketmine's EncryptionContext.
struct Encryptor {
	CipherContext cipher{EVP_CIPHER_CTX_new()};
	DigestContext digest{EVP_MD_CTX_new()};
	unsigned char key[KEY_BYTES];
	uint64_t counter = 0;
	bool broken = false;

	Encryptor(const char *keyBytes, const char *iv) {
		std::memcpy(key, keyBytes, KEY_BYTES);
		if (!cipher || !digest ||
			EVP_EncryptInit_ex(cipher.get(), EVP_aes_256_ctr(), nullptr, key, reinterpret_cast<const unsigned char *>(iv)) != 1 ||
			EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) != 1) {
			OPENSSL_cleanse(key, KEY_BYTES);
			throw std::runtime_error("Failed to initialise AES-256-CTR");
		}
	}

	~Encryptor() {
		OPENSSL_cleanse(key, KEY_BYTES);
	}

	// Does not use the PHP runtime, so that it can run on any thread.
	std::string encrypt(const char *payload, size_t length) {
		if (broken) {
			throw std::runtime_error("Encryptor is in an invalid state");
		}
		if (length > INT32_MAX - CHECKSUM_BYTES) {
			throw std::length_error("Payload is too large to encrypt");
		}
		unsigned char prefix[8];
		for (int i = 0; i < 8; ++i) {
			prefix[i] = static_cast<unsigned char>(counter >> (i * 8));
		}
		unsigned char hash[EVP_MAX_MD_SIZE];
		if (EVP_DigestInit_ex(digest.get(), nullptr, nullptr) != 1 ||
			EVP_DigestUpdate(digest.get(), prefix, sizeof(prefix)) != 1 ||
			EVP_DigestUpdate(digest.get(), payload, length) != 1 ||
			EVP_DigestUpdate(digest.get(), key, KEY_BYTES) != 1 ||
			EVP_DigestFinal_ex(digest.get(), hash, nullptr) != 1) {
			throw std::runtime_error("SHA-256 failed");
		}
		std::string result(length + CHECKSUM_BYTES, '\0');
		auto *out = reinterpret_cast<unsigned char *>(&result[0]);
		int first = 0, second = 0;
		if (EVP_EncryptUpdate(cipher.get(), out, &first, reinterpret_cast<const unsigned char *>(payload), static_cast<int>(length)) != 1) {
			broken = true;
			throw std::runtime_error("AES-256-CTR failed");
		}
		if (EVP_EncryptUpdate(cipher.get(), out + first, &second, hash, CHECKSUM_BYTES) != 1) {
			broken = true;
			throw std::runtime_error("AES-256-CTR failed");
		}
		++counter;
		return result;
	}
};

struct EncryptorObject {
	Encryptor *encryptor;
	zend_object std;
};

zend_class_entry *encryptorClass;
zend_object_handlers encryptorHandlers;

inline EncryptorObject *fromObject(zend_object *object) {
	return reinterpret_cast<EncryptorObject *>(reinterpret_cast<char *>(object) - offsetof(EncryptorObject, std));
}

zend_object *createEncryptor(zend_class_entry *type) {
	auto *object = static_cast<EncryptorObject *>(zend_object_alloc(sizeof(EncryptorObject), type));
	object->encryptor = nullptr;
	zend_object_std_init(&object->std, type);
	object_properties_init(&object->std, type);
	object->std.handlers = &encryptorHandlers;
	return &object->std;
}

void freeEncryptor(zend_object *object) {
	delete fromObject(object)->encryptor;
	zend_object_std_dtor(object);
}

// AES-256-CTR decryptor with truncated SHA-256 checksum verification, matching EncryptionContext::decrypt().
struct Decryptor {
	CipherContext cipher{EVP_CIPHER_CTX_new()};
	DigestContext digest{EVP_MD_CTX_new()};
	unsigned char key[KEY_BYTES];
	uint64_t counter = 0;
	bool broken = false;

	Decryptor(const char *keyBytes, const char *iv) {
		std::memcpy(key, keyBytes, KEY_BYTES);
		if (!cipher || !digest ||
			EVP_DecryptInit_ex(cipher.get(), EVP_aes_256_ctr(), nullptr, key, reinterpret_cast<const unsigned char *>(iv)) != 1 ||
			EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) != 1) {
			ERR_clear_error();
			OPENSSL_cleanse(key, KEY_BYTES);
			throw std::runtime_error("Failed to initialise AES-256-CTR");
		}
	}

	~Decryptor() {
		OPENSSL_cleanse(key, KEY_BYTES);
	}

	std::string decrypt(const char *encrypted, size_t length) {
		if (broken) {
			throw DecodeError(ERR_DECRYPT, "Decryptor is in an invalid state");
		}
		if (length < CHECKSUM_BYTES + 1) {
			throw DecodeError(ERR_DECRYPT, "Payload is too short");
		}
		if (length > INT32_MAX) {
			throw DecodeError(ERR_DECRYPT, "Payload is too large to decrypt");
		}
		std::string decrypted(length, '\0');
		int outLen = 0;
		if (EVP_DecryptUpdate(cipher.get(), reinterpret_cast<unsigned char *>(&decrypted[0]), &outLen,
			reinterpret_cast<const unsigned char *>(encrypted), static_cast<int>(length)) != 1 ||
			static_cast<size_t>(outLen) != length) {
			ERR_clear_error();
			broken = true;
			throw DecodeError(ERR_DECRYPT, "AES-256-CTR failed");
		}
		const size_t payloadLen = length - CHECKSUM_BYTES;
		const uint64_t packetCounter = counter++;
		unsigned char prefix[8];
		for (int i = 0; i < 8; ++i) {
			prefix[i] = static_cast<unsigned char>(packetCounter >> (i * 8));
		}
		unsigned char hash[EVP_MAX_MD_SIZE];
		if (EVP_DigestInit_ex(digest.get(), nullptr, nullptr) != 1 ||
			EVP_DigestUpdate(digest.get(), prefix, sizeof(prefix)) != 1 ||
			EVP_DigestUpdate(digest.get(), decrypted.data(), payloadLen) != 1 ||
			EVP_DigestUpdate(digest.get(), key, KEY_BYTES) != 1 ||
			EVP_DigestFinal_ex(digest.get(), hash, nullptr) != 1) {
			ERR_clear_error();
			throw DecodeError(ERR_DECRYPT, "SHA-256 failed");
		}
		const auto *actual = reinterpret_cast<const unsigned char *>(decrypted.data() + payloadLen);
		if (CRYPTO_memcmp(hash, actual, CHECKSUM_BYTES) != 0) {
			throw DecodeError(
				ERR_DECRYPT,
				"Encrypted packet " + std::to_string(packetCounter) +
				" has invalid checksum (expected " + toHex(hash, CHECKSUM_BYTES) +
				", got " + toHex(actual, CHECKSUM_BYTES) + ")"
			);
		}
		decrypted.resize(payloadLen);
		return decrypted;
	}
};

struct DecryptorObject {
	Decryptor *decryptor;
	zend_object std;
};

zend_class_entry *decryptorClass;
zend_object_handlers decryptorHandlers;

inline DecryptorObject *fromDecryptorObject(zend_object *object) {
	return reinterpret_cast<DecryptorObject *>(reinterpret_cast<char *>(object) - offsetof(DecryptorObject, std));
}

zend_object *createDecryptor(zend_class_entry *type) {
	auto *object = static_cast<DecryptorObject *>(zend_object_alloc(sizeof(DecryptorObject), type));
	object->decryptor = nullptr;
	zend_object_std_init(&object->std, type);
	object_properties_init(&object->std, type);
	object->std.handlers = &decryptorHandlers;
	return &object->std;
}

void freeDecryptor(zend_object *object) {
	delete fromDecryptorObject(object)->decryptor;
	zend_object_std_dtor(object);
}

struct RawBuffer {
	std::unique_ptr<char[]> data;
	size_t size = 0;
};

RawBuffer decompressDeflate(libdeflate_decompressor *dec, const char *data, size_t len, size_t maxSize) {
	if (maxSize == 0) {
		throw DecodeError(ERR_DECOMPRESS, "Failed to decompress data");
	}
	size_t cap = std::min(maxSize, std::max<size_t>(4096, len * 4));
	bool tryZlib = false;
	while (true) {
		// Uninitialized buffer avoids wasting CPU zero-filling multi-MB buffers on zip-bombs.
		std::unique_ptr<char[]> buf(new char[cap]);
		size_t actualOut = 0;
		libdeflate_result res = tryZlib ?
			libdeflate_zlib_decompress(dec, data, len, buf.get(), cap, &actualOut) :
			libdeflate_deflate_decompress(dec, data, len, buf.get(), cap, &actualOut);
		if (res == LIBDEFLATE_SUCCESS) {
			return RawBuffer{std::move(buf), actualOut};
		}
		if (res == LIBDEFLATE_INSUFFICIENT_SPACE) {
			if (cap >= maxSize) {
				throw DecodeError(ERR_DECOMPRESS, "Failed to decompress data");
			}
			cap = cap > maxSize / 2 ? maxSize : cap * 2;
			continue;
		}
		if (!tryZlib && len >= 2) {
			const uint8_t b0 = static_cast<uint8_t>(data[0]);
			const uint8_t b1 = static_cast<uint8_t>(data[1]);
			if ((b0 & 0x0f) == 8 && (((static_cast<uint16_t>(b0) << 8) | b1) % 31) == 0) {
				tryZlib = true;
				continue;
			}
		}
		throw DecodeError(ERR_DECOMPRESS, "Failed to decompress data");
	}
}

// Appends the packets with their varint length prefixes, as PacketBatch::encodeRaw() does.
void frame(std::string &out, const std::vector<zend_string *> &packets) {
	size_t total = 0;
	for (const zend_string *packet : packets) {
		total += ZSTR_LEN(packet) + 5;
	}
	out.clear();
	out.reserve(total);
	for (const zend_string *packet : packets) {
		size_t length = ZSTR_LEN(packet);
		while (length >= 0x80) {
			out.push_back(static_cast<char>(length | 0x80));
			length >>= 7;
		}
		out.push_back(static_cast<char>(length));
		out.append(ZSTR_VAL(packet), ZSTR_LEN(packet));
	}
}

using PacketList = std::vector<zend_string *>;

struct PacketListEqual {
	bool operator()(const PacketList *left, const PacketList *right) const {
		return *left == *right;
	}
};

struct PacketListHash {
	size_t operator()(const PacketList *key) const {
		const auto &packets = *key;
		size_t hash = packets.size();
		for (const zend_string *packet : packets) {
			hash = (hash ^ (reinterpret_cast<uintptr_t>(packet) >> 4)) * static_cast<size_t>(0x9e3779b97f4a7c15ULL);
		}
		return hash;
	}
};

struct PacketListContentHash {
	size_t operator()(const PacketList *key) const {
		size_t hash = key->size();
		for (zend_string *packet : *key) {
			// Zend caches this per string. Packet order affects the hash, and exact comparison checks boundaries.
			hash = (hash ^ zend_string_hash_val(packet)) * static_cast<size_t>(0x9e3779b97f4a7c15ULL);
		}
		return hash;
	}
};

struct PacketListContentEqual {
	bool operator()(const PacketList *left, const PacketList *right) const {
		return std::equal(left->begin(), left->end(), right->begin(), right->end(), zend_string_equals);
	}
};

struct Batch {
	zend_ulong index;
	zend_string *key;
	PacketList packets;
	Encryptor *encryptor;
	std::string result;
	size_t jobIndex = 0;
};

// Sessions which received the same packets share one compressed payload.
struct Job {
	Batch *source = nullptr;
	std::string payload;
	bool hasEncryptor = false;
	zend_string *plain = nullptr; // Borrowed from the first unencrypted return value.
};

struct Scratch {
	CompressorPointer compressor;
	int level = -1;
	std::string raw;
};

class Encoder;
using Phase = void (Encoder::*)(Scratch &);

// Each PHP request owns its workers. They never call Zend or outlive the request.
class Worker {
	std::mutex mutex;
	std::condition_variable changed;
	Encoder *encoder = nullptr;
	Phase phase = nullptr;
	bool stopping = false;
	std::thread thread;

	void loop() {
		Scratch scratch;
		std::unique_lock<std::mutex> lock(mutex);
		for (;;) {
			changed.wait(lock, [&] { return encoder || stopping; });
			if (stopping) {
				return;
			}
			lock.unlock();
			(encoder->*phase)(scratch);
			lock.lock();
			encoder = nullptr;
			changed.notify_one();
		}
	}

public:
	Worker() : thread(&Worker::loop, this) {}

	void start(Encoder *task, Phase fn) {
		std::lock_guard<std::mutex> lock(mutex);
		encoder = task;
		phase = fn;
		changed.notify_one();
	}

	void wait() {
		std::unique_lock<std::mutex> lock(mutex);
		changed.wait(lock, [&] { return !encoder; });
	}

	~Worker() {
		{
			std::lock_guard<std::mutex> lock(mutex);
			stopping = true;
			changed.notify_one();
		}
		thread.join();
	}
};

struct Pool {
	Scratch caller;
	std::unique_ptr<Worker> workers[MAX_THREADS - 1];
};
ZEND_TLS Pool *pool = nullptr;

size_t workerCount(size_t tasks, size_t bytes) {
	static const size_t cores = std::max(1u, std::thread::hardware_concurrency());
	return std::min({MAX_THREADS, tasks, bytes / BYTES_PER_THREAD + 1, cores});
}

class Encoder {
public:
	Encoder(std::vector<Job> &jobs, std::vector<Batch> &batches, int level, bool neverCompress, zend_long threshold) :
		jobs(jobs), batches(batches), level(level), neverCompress(neverCompress), threshold(threshold) {}

	void run(size_t threadCount, size_t encryptedCount) {
		// Phase 1: frame, compress and validate payload sizes before mutating any encryptor state.
		runPhase(threadCount, &Encoder::compressWork);
		if (error) {
			std::rethrow_exception(error);
		}
		if (encryptedCount == 0) {
			return;
		}
		// Shared payloads still have one independent cipher per recipient.
		size_t bytes = 0;
		for (const Batch &batch : batches) {
			if (batch.encryptor) {
				bytes += jobs[batch.jobIndex].payload.size();
			}
		}
		runPhase(workerCount(encryptedCount, bytes), &Encoder::encryptWork);
		if (error) {
			std::rethrow_exception(error);
		}
	}

private:
	std::vector<Job> &jobs;
	std::vector<Batch> &batches;
	const int level;
	const bool neverCompress;
	const zend_long threshold;
	std::atomic<size_t> next{0};
	std::atomic<bool> failed{false};
	std::mutex errorMutex;
	std::exception_ptr error;

	void recordError() {
		failed.store(true, std::memory_order_relaxed);
		const std::lock_guard<std::mutex> lock(errorMutex);
		if (!error) {
			error = std::current_exception();
		}
	}

	void runPhase(size_t threadCount, Phase fn) {
		next.store(0, std::memory_order_relaxed);
		size_t count = 0;
		try {
			while (count + 1 < threadCount) {
				auto &worker = pool->workers[count];
				if (!worker) {
					worker = std::make_unique<Worker>();
				}
				++count;
			}
		} catch (const std::system_error &) {
			// The caller and any available workers can finish the job.
		}
		for (size_t i = 0; i < count; ++i) {
			pool->workers[i]->start(this, fn);
		}
		(this->*fn)(pool->caller);
		for (size_t i = 0; i < count; ++i) {
			pool->workers[i]->wait();
		}
	}

	void compressWork(Scratch &scratch) {
		auto &compressor = scratch.compressor;
		auto &raw = scratch.raw;
		try {
			for (size_t i = next++; i < jobs.size(); i = next++) {
				if (failed.load(std::memory_order_relaxed)) {
					return;
				}
				Job &job = jobs[i];
				frame(raw, job.source->packets);
				std::string &payload = job.payload;
				if (neverCompress || static_cast<zend_long>(raw.size()) < threshold) {
					payload.reserve(1 + raw.size());
					payload.assign(1, TYPE_NONE);
					payload.append(raw);
				} else {
					if (!compressor || scratch.level != level) {
						scratch.level = level;
						compressor.reset(libdeflate_alloc_compressor(level));
						if (!compressor) {
							throw std::bad_alloc();
						}
					}
					payload.resize(1 + libdeflate_deflate_compress_bound(compressor.get(), raw.size()));
					payload[0] = TYPE_ZLIB;
					const size_t size = libdeflate_deflate_compress(compressor.get(), raw.data(), raw.size(), &payload[1], payload.size() - 1);
					if (size == 0) {
						throw std::runtime_error("Compression failed");
					}
					payload.resize(size + 1);
				}
				if (job.hasEncryptor && payload.size() > INT32_MAX - CHECKSUM_BYTES) {
					throw std::length_error("Payload is too large to encrypt");
				}
			}
		} catch (...) {
			recordError();
		}
		if (raw.capacity() > 1024 * 1024) {
			std::string().swap(raw);
		}
	}

	void encryptWork(Scratch &) {
		try {
			for (size_t i = next++; i < batches.size(); i = next++) {
				if (failed.load(std::memory_order_relaxed)) {
					return;
				}
				Batch &batch = batches[i];
				if (batch.encryptor) {
					const auto &payload = jobs[batch.jobIndex].payload;
					batch.result = batch.encryptor->encrypt(payload.data(), payload.size());
				}
			}
		} catch (...) {
			recordError();
		}
	}
};

} // namespace

ZEND_BEGIN_ARG_INFO_EX(arginfo_encryptor_construct, 0, 0, 2)
	ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, iv, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_METHOD(PacketBatchEncryptor, __construct) {
	zend_string *key, *iv;
	ZEND_PARSE_PARAMETERS_START(2, 2)
		Z_PARAM_STR(key)
		Z_PARAM_STR(iv)
	ZEND_PARSE_PARAMETERS_END();
	if (ZSTR_LEN(key) != KEY_BYTES) {
		zend_argument_value_error(1, "must be exactly 32 bytes long");
		RETURN_THROWS();
	}
	if (ZSTR_LEN(iv) != IV_BYTES) {
		zend_argument_value_error(2, "must be exactly 16 bytes long");
		RETURN_THROWS();
	}
	EncryptorObject *object = fromObject(Z_OBJ_P(ZEND_THIS));
	if (object->encryptor != nullptr) {
		zend_throw_error(nullptr, "PacketBatchEncryptor is already initialised");
		RETURN_THROWS();
	}
	try {
		object->encryptor = new Encryptor(ZSTR_VAL(key), ZSTR_VAL(iv));
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_encryptor_encrypt, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, payload, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_METHOD(PacketBatchEncryptor, encrypt) {
	zend_string *payload;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(payload)
	ZEND_PARSE_PARAMETERS_END();
	Encryptor *encryptor = fromObject(Z_OBJ_P(ZEND_THIS))->encryptor;
	if (encryptor == nullptr) {
		zend_throw_error(nullptr, "PacketBatchEncryptor is not initialised");
		RETURN_THROWS();
	}
	try {
		const std::string result = encryptor->encrypt(ZSTR_VAL(payload), ZSTR_LEN(payload));
		RETVAL_STRINGL(result.data(), result.size());
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_packetbatch_encode, 0, 4, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO(0, batches, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO(0, encryptors, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO(0, level, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO(0, threshold, IS_LONG, 1)
ZEND_END_ARG_INFO()

PHP_FUNCTION(packetbatch_encode) {
	HashTable *batches, *encryptors;
	zend_long level, threshold = 0;
	bool neverCompress;
	ZEND_PARSE_PARAMETERS_START(4, 4)
		Z_PARAM_ARRAY_HT(batches)
		Z_PARAM_ARRAY_HT(encryptors)
		Z_PARAM_LONG(level)
		Z_PARAM_LONG_OR_NULL(threshold, neverCompress)
	ZEND_PARSE_PARAMETERS_END();
	if (level < 0 || level > 12) {
		zend_argument_value_error(3, "must be between 0 and 12");
		RETURN_THROWS();
	}

	try {
		// Check every argument first. Encryption changes the state of a session, so it must not stop halfway.
		std::vector<Batch> work;
		work.reserve(zend_hash_num_elements(batches));
		std::unordered_set<Encryptor *> usedEncryptors;
		usedEncryptors.reserve(std::min(zend_hash_num_elements(batches), zend_hash_num_elements(encryptors)));
		zend_ulong index;
		zend_string *key;
		zval *value;
		ZEND_HASH_FOREACH_KEY_VAL(batches, index, key, value) {
			ZVAL_DEREF(value);
			if (Z_TYPE_P(value) != IS_ARRAY) {
				throw std::invalid_argument("Each batch must be an array of packet buffers");
			}
			Batch batch{index, key, {}, nullptr, {}};
			batch.packets.reserve(zend_hash_num_elements(Z_ARRVAL_P(value)));
			zval *packet;
			ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(value), packet) {
				ZVAL_DEREF(packet);
				if (Z_TYPE_P(packet) != IS_STRING) {
					throw std::invalid_argument("Packet buffers must be strings");
				}
				batch.packets.push_back(Z_STR_P(packet));
			} ZEND_HASH_FOREACH_END();
			zval *encryptor = key != nullptr ? zend_hash_find_deref(encryptors, key) : zend_hash_index_find_deref(encryptors, index);
			if (encryptor != nullptr && Z_TYPE_P(encryptor) != IS_NULL) {
				if (Z_TYPE_P(encryptor) != IS_OBJECT || Z_OBJCE_P(encryptor) != encryptorClass || fromObject(Z_OBJ_P(encryptor))->encryptor == nullptr) {
					throw std::invalid_argument("Encryptors must be initialised PacketBatchEncryptor objects or null");
				}
				batch.encryptor = fromObject(Z_OBJ_P(encryptor))->encryptor;
				if (!usedEncryptors.insert(batch.encryptor).second) {
					throw std::invalid_argument("An encryptor cannot be used by more than one batch");
				}
			}
			work.push_back(std::move(batch));
		} ZEND_HASH_FOREACH_END();

		std::vector<Job> jobs;
		// All batches are now in their final locations. Borrow packet lists until indexing is complete.
		std::unordered_map<const PacketList *, size_t, PacketListHash, PacketListEqual> jobIndexes;
		jobIndexes.reserve(work.size());
		std::unordered_map<const PacketList *, size_t, PacketListContentHash, PacketListContentEqual> contentIndexes;
		const Batch *firstComparable = nullptr;
		size_t bytes = 0;
		for (Batch &batch : work) {
			const auto inserted = jobIndexes.try_emplace(&batch.packets, jobs.size());
			if (inserted.second) {
				size_t batchBytes = 0;
				for (const zend_string *packet : batch.packets) {
					batchBytes += ZSTR_LEN(packet);
				}
				size_t jobIndex = jobs.size();
				// Skip content indexing for known identity matches, large buffers and batches too small to compress.
				if (work.size() > 1 && !neverCompress && batchBytes <= MAX_CONTENT_MATCH_BYTES &&
					batch.packets.size() <= MAX_CONTENT_MATCH_PACKETS &&
					static_cast<zend_long>(batchBytes + batch.packets.size() * 5) >= threshold) {
					if (firstComparable == nullptr) {
						firstComparable = &batch;
					} else {
						if (contentIndexes.empty()) {
							contentIndexes.reserve(work.size());
							contentIndexes.emplace(&firstComparable->packets, firstComparable->jobIndex);
						}
						jobIndex = contentIndexes.try_emplace(&batch.packets, jobIndex).first->second;
					}
				}
				inserted.first->second = jobIndex;
				if (jobIndex == jobs.size()) {
					jobs.emplace_back();
					jobs.back().source = &batch;
					bytes += batchBytes;
				}
			}
			batch.jobIndex = inserted.first->second;
			Job &job = jobs[batch.jobIndex];
			if (batch.encryptor != nullptr) {
				job.hasEncryptor = true;
			}
		}
		if (!pool) {
			pool = new Pool();
		}
		const size_t threads = neverCompress ? 1 : workerCount(jobs.size(), bytes);
		Encoder(jobs, work, static_cast<int>(level), neverCompress, threshold).run(threads, usedEncryptors.size());

		array_init_size(return_value, zend_hash_num_elements(batches));
		for (const Batch &batch : work) {
			zval result;
			if (batch.encryptor) {
				ZVAL_STRINGL(&result, batch.result.data(), batch.result.size());
			} else {
				Job &job = jobs[batch.jobIndex];
				if (job.plain) {
					ZVAL_STR_COPY(&result, job.plain);
				} else {
					ZVAL_STRINGL(&result, job.payload.data(), job.payload.size());
					job.plain = Z_STR(result);
				}
			}
			if (batch.key != nullptr) {
				zend_hash_update(Z_ARRVAL_P(return_value), batch.key, &result);
			} else {
				zend_hash_index_update(Z_ARRVAL_P(return_value), batch.index, &result);
			}
		}
	} catch (const std::invalid_argument &e) {
		zend_value_error("%s", e.what());
		RETURN_THROWS();
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

static const zend_function_entry encryptor_methods[] = {
	PHP_ME(PacketBatchEncryptor, __construct, arginfo_encryptor_construct, ZEND_ACC_PUBLIC)
	PHP_ME(PacketBatchEncryptor, encrypt, arginfo_encryptor_encrypt, ZEND_ACC_PUBLIC)
	PHP_FE_END
};

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_packetbatch_broadcast, 0, 2, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, sessions, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO(0, packets, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

// Keep the original zend_strings so identical batches still share compression.
// Reject unsupported sessions before changing any queue (including plugin subclasses).
PHP_FUNCTION(packetbatch_broadcast) {
	HashTable *sessions, *packets;
	ZEND_PARSE_PARAMETERS_START(2, 2)
		Z_PARAM_ARRAY_HT(sessions)
		Z_PARAM_ARRAY_HT(packets)
	ZEND_PARSE_PARAMETERS_END();
	zval *packet, *session;
	ZEND_HASH_FOREACH_VAL(packets, packet) {
		if (Z_TYPE_P(packet) != IS_STRING) {
			RETURN_FALSE;
		}
	} ZEND_HASH_FOREACH_END();
	zend_class_entry *ce = nullptr;
	uint32_t offset = 0;
	ZEND_HASH_FOREACH_VAL(sessions, session) {
		if (Z_TYPE_P(session) != IS_OBJECT) {
			RETURN_FALSE;
		}
		if (!ce) {
			ce = Z_OBJCE_P(session);
			if (!zend_string_equals_literal(ce->name, "pocketmine\\network\\mcpe\\NetworkSession")) {
				RETURN_FALSE;
			}
			auto *info = static_cast<zend_property_info *>(zend_hash_str_find_ptr(&ce->properties_info, ZEND_STRL("sendBuffer")));
			if (!info || !(info->flags & ZEND_ACC_PRIVATE) || (info->flags & (ZEND_ACC_STATIC | ZEND_ACC_READONLY))) {
				RETURN_FALSE;
			}
#if PHP_VERSION_ID >= 80400
			if (info->hooks || (info->flags & ZEND_ACC_VIRTUAL)) {
				RETURN_FALSE;
			}
#endif
			offset = info->offset;
		}
		if (Z_OBJCE_P(session) != ce) {
			RETURN_FALSE;
		}
		zval *buffer = OBJ_PROP(Z_OBJ_P(session), offset);
		if (Z_TYPE_P(buffer) != IS_ARRAY || !zend_array_is_list(Z_ARRVAL_P(buffer)) ||
				Z_ARRVAL_P(buffer)->nNextFreeElement > static_cast<zend_long>(zend_hash_num_elements(Z_ARRVAL_P(buffer)))) {
			RETURN_FALSE;
		}
	} ZEND_HASH_FOREACH_END();
	ZEND_HASH_FOREACH_VAL(sessions, session) {
		zval *buffer = OBJ_PROP(Z_OBJ_P(session), offset);
		SEPARATE_ARRAY(buffer);
		ZEND_HASH_FOREACH_VAL(packets, packet) {
			Z_TRY_ADDREF_P(packet);
			zend_hash_next_index_insert(Z_ARRVAL_P(buffer), packet);
		} ZEND_HASH_FOREACH_END();
	} ZEND_HASH_FOREACH_END();
	RETURN_TRUE;
}

ZEND_BEGIN_ARG_INFO_EX(arginfo_decryptor_construct, 0, 0, 2)
	ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, iv, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_METHOD(PacketBatchDecryptor, __construct) {
	zend_string *key, *iv;
	ZEND_PARSE_PARAMETERS_START(2, 2)
		Z_PARAM_STR(key)
		Z_PARAM_STR(iv)
	ZEND_PARSE_PARAMETERS_END();
	if (ZSTR_LEN(key) != KEY_BYTES) {
		zend_argument_value_error(1, "must be exactly 32 bytes long");
		RETURN_THROWS();
	}
	if (ZSTR_LEN(iv) != IV_BYTES) {
		zend_argument_value_error(2, "must be exactly 16 bytes long");
		RETURN_THROWS();
	}
	DecryptorObject *object = fromDecryptorObject(Z_OBJ_P(ZEND_THIS));
	if (object->decryptor != nullptr) {
		zend_throw_error(nullptr, "PacketBatchDecryptor is already initialised");
		RETURN_THROWS();
	}
	try {
		object->decryptor = new Decryptor(ZSTR_VAL(key), ZSTR_VAL(iv));
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_decryptor_decrypt, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, payload, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_METHOD(PacketBatchDecryptor, decrypt) {
	zend_string *payload;
	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(payload)
	ZEND_PARSE_PARAMETERS_END();
	Decryptor *decryptor = fromDecryptorObject(Z_OBJ_P(ZEND_THIS))->decryptor;
	if (decryptor == nullptr) {
		zend_throw_error(nullptr, "PacketBatchDecryptor is not initialised");
		RETURN_THROWS();
	}
	try {
		const std::string result = decryptor->decrypt(ZSTR_VAL(payload), ZSTR_LEN(payload));
		RETVAL_STRINGL(result.data(), result.size());
	} catch (const DecodeError &e) {
		zend_throw_exception(zend_ce_exception, e.what(), e.code);
		RETURN_THROWS();
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_packetbatch_decode, 0, 6, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO(0, payload, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, decryptor, PacketBatchDecryptor, 1)
	ZEND_ARG_TYPE_INFO(0, enableCompression, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, expectedCompressionType, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO(0, maxDecompressionSize, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO(0, maxPackets, IS_LONG, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(packetbatch_decode) {
	zend_string *payload;
	zval *decryptorZv = nullptr;
	bool enableCompression;
	zend_long expectedCompressionType, maxDecompressionSize, maxPackets;
	ZEND_PARSE_PARAMETERS_START(6, 6)
		Z_PARAM_STR(payload)
		Z_PARAM_OBJECT_OF_CLASS_OR_NULL(decryptorZv, decryptorClass)
		Z_PARAM_BOOL(enableCompression)
		Z_PARAM_LONG(expectedCompressionType)
		Z_PARAM_LONG(maxDecompressionSize)
		Z_PARAM_LONG(maxPackets)
	ZEND_PARSE_PARAMETERS_END();

	if (maxDecompressionSize < 1) {
		zend_argument_value_error(5, "must be greater than or equal to 1");
		RETURN_THROWS();
	}
	if (maxPackets < 1) {
		zend_argument_value_error(6, "must be greater than or equal to 1");
		RETURN_THROWS();
	}

	try {
		std::string decryptedStorage;
		const char *data = ZSTR_VAL(payload);
		size_t dataLen = ZSTR_LEN(payload);

		if (decryptorZv != nullptr) {
			Decryptor *decryptor = fromDecryptorObject(Z_OBJ_P(decryptorZv))->decryptor;
			if (decryptor == nullptr) {
				zend_throw_error(nullptr, "PacketBatchDecryptor is not initialised");
				RETURN_THROWS();
			}
			decryptedStorage = decryptor->decrypt(data, dataLen);
			data = decryptedStorage.data();
			dataLen = decryptedStorage.size();
		}

		if (dataLen < 1) {
			throw DecodeError(ERR_EMPTY_PAYLOAD, "No bytes in payload");
		}

		RawBuffer decompressedStorage;
		if (enableCompression) {
			const uint8_t typeId = static_cast<uint8_t>(data[0]);
			const char *body = data + 1;
			const size_t bodyLen = dataLen - 1;
			if (typeId == static_cast<uint8_t>(TYPE_NONE)) {
				data = body;
				dataLen = bodyLen;
			} else if (static_cast<zend_long>(typeId) == expectedCompressionType && typeId == static_cast<uint8_t>(TYPE_ZLIB)) {
				if (decompressor == nullptr) {
					decompressor = libdeflate_alloc_decompressor();
					if (decompressor == nullptr) {
						throw std::bad_alloc();
					}
				}
				decompressedStorage = decompressDeflate(decompressor, body, bodyLen, static_cast<size_t>(maxDecompressionSize));
				data = decompressedStorage.data.get();
				dataLen = decompressedStorage.size;
			} else {
				throw DecodeError(ERR_COMPRESSION_TYPE, "Packet compressed with unexpected compression type " + std::to_string(typeId));
			}
		}

		array_init(return_value);
		size_t pos = 0;
		size_t count = 0;
		while (pos < dataLen) {
			uint32_t pktLen = 0;
			bool terminated = false;
			for (unsigned shift = 0; shift < 35; shift += 7) {
				if (pos >= dataLen) {
					zval_ptr_dtor(return_value);
					ZVAL_NULL(return_value);
					throw DecodeError(ERR_BATCH_DECODE, "Error decoding packet " + std::to_string(count) + " in batch: Not enough bytes left in buffer");
				}
				const uint8_t byte = static_cast<uint8_t>(data[pos++]);
				pktLen |= static_cast<uint32_t>(byte & 0x7f) << shift;
				if ((byte & 0x80) == 0) {
					terminated = true;
					break;
				}
			}
			if (!terminated) {
				zval_ptr_dtor(return_value);
				ZVAL_NULL(return_value);
				throw DecodeError(ERR_BATCH_DECODE, "Error decoding packet " + std::to_string(count) + " in batch: VarInt did not terminate after 5 bytes!");
			}
			if (pktLen > dataLen - pos) {
				zval_ptr_dtor(return_value);
				ZVAL_NULL(return_value);
				throw DecodeError(ERR_BATCH_DECODE, "Error decoding packet " + std::to_string(count) + " in batch: Not enough bytes left in buffer");
			}
			if (++count >= static_cast<size_t>(maxPackets)) {
				zval_ptr_dtor(return_value);
				ZVAL_NULL(return_value);
				throw DecodeError(ERR_HARD_LIMIT, "Reached hard limit of " + std::to_string(maxPackets) + " per batch packet");
			}
			add_next_index_stringl(return_value, data + pos, pktLen);
			pos += pktLen;
		}
	} catch (const DecodeError &e) {
		zend_throw_exception(zend_ce_exception, e.what(), e.code);
		RETURN_THROWS();
	} catch (const std::exception &e) {
		zend_throw_error(nullptr, "%s", e.what());
		RETURN_THROWS();
	}
}

static const zend_function_entry decryptor_methods[] = {
	PHP_ME(PacketBatchDecryptor, __construct, arginfo_decryptor_construct, ZEND_ACC_PUBLIC)
	PHP_ME(PacketBatchDecryptor, decrypt, arginfo_decryptor_decrypt, ZEND_ACC_PUBLIC)
	PHP_FE_END
};

static const zend_function_entry packetbatch_functions[] = {
	PHP_FE(packetbatch_broadcast, arginfo_packetbatch_broadcast)
	PHP_FE(packetbatch_encode, arginfo_packetbatch_encode)
	PHP_FE(packetbatch_decode, arginfo_packetbatch_decode)
	PHP_FE_END
};

PHP_MINIT_FUNCTION(packetbatch) {
	zend_class_entry ce;
	INIT_CLASS_ENTRY(ce, "PacketBatchEncryptor", encryptor_methods);
	encryptorClass = zend_register_internal_class(&ce);
	encryptorClass->ce_flags |= ZEND_ACC_FINAL | ZEND_ACC_NO_DYNAMIC_PROPERTIES | ZEND_ACC_NOT_SERIALIZABLE;
	encryptorClass->create_object = createEncryptor;
	std::memcpy(&encryptorHandlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	encryptorHandlers.offset = offsetof(EncryptorObject, std);
	encryptorHandlers.free_obj = freeEncryptor;
	encryptorHandlers.clone_obj = nullptr; // two streams with the same key and counter would leak plaintext

	zend_class_entry dce;
	INIT_CLASS_ENTRY(dce, "PacketBatchDecryptor", decryptor_methods);
	decryptorClass = zend_register_internal_class(&dce);
	decryptorClass->ce_flags |= ZEND_ACC_FINAL | ZEND_ACC_NO_DYNAMIC_PROPERTIES | ZEND_ACC_NOT_SERIALIZABLE;
	decryptorClass->create_object = createDecryptor;
	std::memcpy(&decryptorHandlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	decryptorHandlers.offset = offsetof(DecryptorObject, std);
	decryptorHandlers.free_obj = freeDecryptor;
	decryptorHandlers.clone_obj = nullptr;

	return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(packetbatch) {
	delete pool;
	pool = nullptr;
	if (decompressor != nullptr) {
		libdeflate_free_decompressor(decompressor);
		decompressor = nullptr;
	}
	return SUCCESS;
}

PHP_MINFO_FUNCTION(packetbatch) {
	php_info_print_table_start();
	php_info_print_table_row(2, "packetbatch support", "enabled");
	php_info_print_table_row(2, "Version", PHP_PACKETBATCH_VERSION);
	php_info_print_table_end();
}

zend_module_entry packetbatch_module_entry = {
	STANDARD_MODULE_HEADER,
	"packetbatch",
	packetbatch_functions,
	PHP_MINIT(packetbatch),
	nullptr, nullptr, PHP_RSHUTDOWN(packetbatch),
	PHP_MINFO(packetbatch),
	PHP_PACKETBATCH_VERSION,
	STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_PACKETBATCH
extern "C" {
ZEND_GET_MODULE(packetbatch)
}
#endif

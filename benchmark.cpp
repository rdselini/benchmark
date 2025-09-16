#include <benchmark/benchmark.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <vector>
#include <stdexcept>
#include <iostream>

void handle_openssl_errors() {
    throw std::runtime_error("An OpenSSL error occurred.");
}

class SSLDecryptFixture : public benchmark::Fixture {
public:
    void SetUp(const ::benchmark::State& state) override {
        cipher_ = EVP_aes_256_gcm();
        key_.resize(EVP_CIPHER_key_length(cipher_));
        iv_.resize(EVP_CIPHER_iv_length(cipher_));
        tag_.resize(16);

        const size_t data_size = state.range(0);
        plaintext_.resize(data_size);
        encrypted_text_.resize(data_size + EVP_CIPHER_block_size(cipher_));
        decrypted_text_.resize(data_size + EVP_CIPHER_block_size(cipher_));

        if (RAND_bytes(key_.data(), key_.size()) != 1) handle_openssl_errors();
        if (RAND_bytes(iv_.data(), iv_.size()) != 1) handle_openssl_errors();
        if (RAND_bytes(plaintext_.data(), plaintext_.size()) != 1) handle_openssl_errors();

        encrypt_data();
    }

    void TearDown(const ::benchmark::State& state) override {
    }

protected:
    void encrypt_data() {
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) handle_openssl_errors();

        if (EVP_EncryptInit_ex(ctx, cipher_, NULL, key_.data(), iv_.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            handle_openssl_errors();
        }

        int len = 0;
        encrypted_len_ = 0;

        if (EVP_EncryptUpdate(ctx, encrypted_text_.data(), &len, plaintext_.data(), plaintext_.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            handle_openssl_errors();
        }
        encrypted_len_ = len;

        if (EVP_EncryptFinal_ex(ctx, encrypted_text_.data() + len, &len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            handle_openssl_errors();
        }
        encrypted_len_ += len;

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            handle_openssl_errors();
        }

        EVP_CIPHER_CTX_free(ctx);
    }

    const EVP_CIPHER* cipher_;
    std::vector<unsigned char> key_;
    std::vector<unsigned char> iv_;
    std::vector<unsigned char> tag_;
    std::vector<unsigned char> plaintext_;
    std::vector<unsigned char> encrypted_text_;
    std::vector<unsigned char> decrypted_text_;
    int encrypted_len_;
};


BENCHMARK_DEFINE_F(SSLDecryptFixture, AES_256_GCM_Decrypt)(benchmark::State& state) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        state.SkipWithError("Failed to create EVP_CIPHER_CTX");
        return;
    }

    for (auto _ : state) {
        int len = 0;
        int decrypted_len = 0;

        if (EVP_DecryptInit_ex(ctx, cipher_, NULL, key_.data(), iv_.data()) != 1) {
            state.SkipWithError("EVP_DecryptInit_ex failed");
            break;
        }

        if (EVP_DecryptUpdate(ctx, decrypted_text_.data(), &len, encrypted_text_.data(), encrypted_len_) != 1) {
            state.SkipWithError("EVP_DecryptUpdate failed");
            break;
        }
        decrypted_len = len;

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_.data()) != 1) {
            state.SkipWithError("Failed to set GCM tag");
            break;
        }

        if (EVP_DecryptFinal_ex(ctx, decrypted_text_.data() + len, &len) <= 0) {
            state.SkipWithError("Decryption failed (tag mismatch or other error)");
            break;
        }
        decrypted_len += len;
    }
    
    EVP_CIPHER_CTX_free(ctx);

    state.SetBytesProcessed(state.iterations() * state.range(0));
    state.SetLabel("DataSize:" + std::to_string(state.range(0)) + "B");
}

BENCHMARK_REGISTER_F(SSLDecryptFixture, AES_256_GCM_Decrypt)
    ->Arg(1024)       // 1 KB
    ->Arg(16 * 1024)  // 16 KB
    ->Arg(45 * 1024)
    ->Arg(128 * 1024) // 128 KB
    ->Unit(benchmark::kMicrosecond);

BENCHMARK_MAIN();

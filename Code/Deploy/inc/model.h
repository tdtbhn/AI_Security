/**
 * @file model.h
 * @brief Chạy mô hình TCN hai nhánh bằng TensorFlow Lite (C++ API).
 *
 * Dùng trực tiếp các file đã convert trong quantize_model.ipynb:
 * - model/holdout_float32.tflite (float32): được chép vào chương trình lúc biên dịch, dùng khi không chỉ định file;
 * - model/holdout_int8.tflite (int8 bên trong, vào/ra float32).
 *
 * Lớp chuẩn hóa nằm sẵn trong mô hình, nên đầu vào là đặc trưng thô của compute_features().
 */
#pragma once

#include <memory>
#include <string>
#include <vector>

namespace iotguard
{

    /** @brief Tùy chọn chạy TensorFlow Lite. */
    struct ModelOptions
    {
        int num_threads = 1;     ///< router: 1 luồng là đủ
        bool use_xnnpack = true; ///< tắt khi build cho CPU không hỗ trợ XNNPACK (MIPS)
    };

    /** @brief Một mô hình .tflite đã nạp. Không an toàn đa luồng: predict() chỉ được gọi từ một luồng. */
    class TfliteModel
    {
    public:
        /**
         * @brief Nạp mô hình và kiểm tra nó có 2 đầu vào (pcap, conntrack) và 1 đầu ra với số chiều đúng.
         * @param[in] path File .tflite; rỗng: dùng model có sẵn trong chương trình.
         * @param[in] opt Tùy chọn chạy.
         * @param[out] error Lý do khi không nạp được; có thể là nullptr.
         * @return Mô hình đã sẵn sàng, hoặc nullptr nếu không nạp được.
         */
        static std::unique_ptr<TfliteModel> load(const std::string &path, const ModelOptions &opt, std::string *error);
        ~TfliteModel();

        /** @brief Số giây trong cửa sổ của nhánh pcap. @return 10. */
        int T() const { return T_; }
        /** @brief Số đặc trưng của nhánh pcap. @return 20 (v3) hoặc 16 (v2). */
        int F() const { return F_; }
        /** @brief Số giây trong cửa sổ của nhánh conntrack. @return 30. */
        int T_ct() const { return T_ct_; }
        /** @brief Số đặc trưng của nhánh conntrack. @return 7, hoặc 4 (v1). */
        int F_ct() const { return F_ct_; }
        /** @brief Số lớp ở đầu ra. @return 5 (v3) hoặc 4 (v2). */
        int num_classes() const { return C_; }
        /** @brief Mô hình có tensor int8 bên trong không. @return true nếu là bản int8. */
        bool is_quantized() const { return quantized_; }

        /**
         * @brief Suy luận n cửa sổ một lần. Dữ liệu xếp theo thứ tự [cửa sổ][giây][đặc trưng].
         * @param[in] n Số cửa sổ; n <= 0 thì không làm gì và trả về true.
         * @param[in] pcap n*T*F giá trị.
         * @param[in] ct n*T_ct*F_ct giá trị.
         * @param[out] prob n*C xác suất softmax, C = num_classes().
         * @return false nếu TFLite báo lỗi; khi đó prob không dùng được.
         */
        bool predict(int n, const float *pcap, const float *ct, float *prob);

    private:
        TfliteModel() = default;

        /**
         * @brief Cấp phát lại các tensor cho n cửa sổ; không làm gì nếu n không đổi so với lần trước.
         * @param[in] n Số cửa sổ một lần suy luận.
         * @return false nếu TFLite không đổi được kích thước hoặc không cấp phát được.
         */
        bool prepare(int n);

        struct Impl; ///< giữ các đối tượng TFLite, để header này không phụ thuộc TFLite
        std::unique_ptr<Impl> impl_;
        int in_pcap_ = -1, in_ct_ = -1, out_ = -1; ///< chỉ số tensor
        int T_ = 0, F_ = 0, T_ct_ = 0, F_ct_ = 0, C_ = 0;
        int batch_ = 0;
        bool quantized_ = false;
    };

} // namespace iotguard

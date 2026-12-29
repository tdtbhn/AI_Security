/**
 * @file model.h
 * @brief Chạy mô hình TCN hai nhánh.
 *
 * Bộ chạy được chọn lúc build, mỗi chương trình chỉ có một bộ:
 * - ONNX Runtime (mặc định, model_onnx.cc): đọc file .onnx;
 * - TensorFlow Lite (make ENGINE=tflite, model_tflite.cc): đọc file .tflite.
 *
 * File model/holdout_float32 của bộ chạy đó được chép vào chương trình lúc biên dịch, dùng khi không chỉ định file.
 * predict() luôn nhận đặc trưng thô của compute_features(): model float32 có lớp chuẩn hóa nằm sẵn bên trong; model
 * int8 tạo từ 29/12/2026 thì μ, σ ghi kèm trong file .tflite và model_tflite.cc tự chuẩn hóa.
 */
#pragma once

#include <memory>
#include <string>
#include <vector>

namespace iotguard
{

    /** @brief Tùy chọn chạy mô hình. */
    struct ModelOptions
    {
        int num_threads = 1;     ///< router: 1 luồng là đủ
        bool use_xnnpack = true; ///< chỉ có tác dụng với TensorFlow Lite
    };

    /** @brief Một mô hình đã nạp. Không an toàn đa luồng: predict() chỉ được gọi từ một luồng. */
    class Model
    {
    public:
        /**
         * @brief Nạp mô hình và kiểm tra nó có 2 đầu vào (pcap, conntrack) và 1 đầu ra với số chiều đúng.
         * @param[in] path File .onnx hoặc .tflite, đúng với bộ chạy; rỗng: dùng model có sẵn trong chương trình.
         * @param[in] opt Tùy chọn chạy.
         * @param[out] error Lý do khi không nạp được; có thể là nullptr.
         * @return Mô hình đã sẵn sàng, hoặc nullptr nếu không nạp được.
         */
        static std::unique_ptr<Model> load(const std::string &path, const ModelOptions &opt, std::string *error);
        ~Model();

        /** @brief Số giây trong cửa sổ của nhánh pcap. @return 10. */
        int T() const { return T_; }
        /** @brief Số đặc trưng của nhánh pcap. @return 25 (v5), 20 (v3, v4) hoặc 16 (v2). */
        int F() const { return F_; }
        /** @brief Số giây trong cửa sổ của nhánh conntrack. @return 30. */
        int T_ct() const { return T_ct_; }
        /** @brief Số đặc trưng của nhánh conntrack. @return 7, hoặc 4 (v1). */
        int F_ct() const { return F_ct_; }
        /** @brief Số lớp ở đầu ra. @return 9 (v5), 5 (v3, v4) hoặc 4 (v2). */
        int num_classes() const { return C_; }
        /** @brief Mô hình có tensor int8 bên trong không. @return true nếu là bản int8. */
        bool is_quantized() const { return quantized_; }
        /** @brief Tên bộ chạy, để in ra. @return "ONNX Runtime" hoặc "TensorFlow Lite". */
        static const char *engine();

        /**
         * @brief Suy luận n cửa sổ một lần. Dữ liệu xếp theo thứ tự [cửa sổ][giây][đặc trưng].
         * @param[in] n Số cửa sổ; n <= 0 thì không làm gì và trả về true.
         * @param[in] pcap n*T*F giá trị.
         * @param[in] ct n*T_ct*F_ct giá trị.
         * @param[out] prob n*C xác suất softmax, C = num_classes().
         * @return false nếu bộ chạy báo lỗi; khi đó prob không dùng được.
         */
        bool predict(int n, const float *pcap, const float *ct, float *prob);

    private:
        Model() = default;

        struct Impl; ///< đối tượng của bộ chạy, để header này không phụ thuộc thư viện nào
        std::unique_ptr<Impl> impl_;
        int T_ = 0, F_ = 0, T_ct_ = 0, F_ct_ = 0, C_ = 0;
        bool quantized_ = false;
    };

} // namespace iotguard

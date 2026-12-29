// Mô hình TCN hai nhánh. Model::load() chọn bộ chạy theo đuôi file:
//   *.onnx  -> ONNX Runtime    (model_onnx.cpp)
//   còn lại -> TensorFlow Lite (model_tflite.cpp)
// predict() luôn nhận đặc trưng thô của compute_features(). Bản float32 có lớp chuẩn hóa nằm sẵn trong mô hình.
// Bản int8 mới thì không: μ, σ ghi kèm trong file .tflite, model_tflite.cpp chuẩn hóa trước khi đưa vào mô hình.
// File không kèm μ, σ (float32, int8 v3) được chạy thẳng trên đặc trưng thô.
#pragma once

#include <memory>
#include <string>

namespace iotguard
{

    struct ModelOptions
    {
        int num_threads = 1;     // router: 1 luồng là đủ
        bool use_xnnpack = true; // chỉ cho TFLite; tắt khi build cho CPU không hỗ trợ XNNPACK (MIPS)
    };

    class Model
    {
    public:
        // Trả về nullptr và ghi lý do vào *error nếu không nạp được.
        static std::unique_ptr<Model> load(const std::string &path, const ModelOptions &opt, std::string *error);
        virtual ~Model() = default;

        int T() const { return T_; }                     // 10
        int F() const { return F_; }                     // 25 (v5), 20 (v3, v4) hoặc 16 (v2)
        int T_ct() const { return T_ct_; }               // 30
        int F_ct() const { return F_ct_; }               // 7, hoặc 4 (v1)
        int num_classes() const { return C_; }           // 9 (v5), 5 (v3, v4) hoặc 4 (v2)
        bool is_quantized() const { return quantized_; } // có tensor int8 bên trong
        virtual const char *engine() const = 0;          // tên bộ chạy, để in ra

        // n cửa sổ một lần. pcap: n*T*F, ct: n*T_ct*F_ct (theo thứ tự [cửa sổ][giây][đặc trưng]),
        // prob: n*C xác suất softmax. Trả về false nếu bộ chạy báo lỗi.
        virtual bool predict(int n, const float *pcap, const float *ct, float *prob) = 0;

    protected:
        int T_ = 0, F_ = 0, T_ct_ = 0, F_ct_ = 0, C_ = 0;
        bool quantized_ = false;
    };

    // Hai bộ chạy; nơi khác chỉ gọi Model::load().
    std::unique_ptr<Model> load_onnx(const std::string &path, const ModelOptions &opt, std::string *error);
    std::unique_ptr<Model> load_tflite(const std::string &path, const ModelOptions &opt, std::string *error);

} // namespace iotguard

// Chạy mô hình TCN hai nhánh bằng TensorFlow Lite (C++ API).
//
// Dùng trực tiếp các file đã convert trong quantize_model.ipynb:
//   Model/holdout_int8.tflite     (int8 bên trong, vào/ra float32)
//   Model/holdout_float32.tflite  (float32)
// Lớp chuẩn hóa nằm sẵn trong mô hình, nên đầu vào là đặc trưng thô của compute_features().
#pragma once

#include <memory>
#include <string>
#include <vector>

namespace iotguard
{

    struct ModelOptions
    {
        int num_threads = 1;     // router: 1 luồng là đủ
        bool use_xnnpack = true; // tắt khi build cho CPU không hỗ trợ XNNPACK (MIPS)
    };

    class TfliteModel
    {
    public:
        // Trả về nullptr và ghi lý do vào *error nếu không nạp được.
        static std::unique_ptr<TfliteModel> load(const std::string &path, const ModelOptions &opt, std::string *error);
        ~TfliteModel();

        int T() const { return T_; }                     // 10
        int F() const { return F_; }                     // 20 (v3) hoặc 16 (v2)
        int T_ct() const { return T_ct_; }               // 30
        int F_ct() const { return F_ct_; }               // 7, hoặc 4 (v1)
        int num_classes() const { return C_; }           // 5 (v3) hoặc 4 (v2)
        bool is_quantized() const { return quantized_; } // có tensor int8 bên trong

        // n cửa sổ một lần. pcap: n*T*F, ct: n*T_ct*F_ct (theo thứ tự [cửa sổ][giây][đặc trưng]),
        // prob: n*C xác suất softmax. Trả về false nếu TFLite báo lỗi.
        bool predict(int n, const float *pcap, const float *ct, float *prob);

    private:
        TfliteModel() = default;
        bool prepare(int n);

        struct Impl; // giữ các đối tượng TFLite, để header này không phụ thuộc TFLite
        std::unique_ptr<Impl> impl_;
        int in_pcap_ = -1, in_ct_ = -1, out_ = -1; // chỉ số tensor
        int T_ = 0, F_ = 0, T_ct_ = 0, F_ct_ = 0, C_ = 0;
        int batch_ = 0;
        bool quantized_ = false;
    };

} // namespace iotguard

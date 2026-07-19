/*
 * HunterHK - 密钥验证 C 扩展
 * 将核心验证逻辑迁移到 C，增加反编译难度
 * 
 * 编译命令:
 *   Windows: cl /LD _key_verify.c /Fe_key_verify.pyd
 *   Linux: gcc -shared -fPIC -o _key_verify.so _key_verify.c -lssl -lcrypto -I/usr/include/python3.x
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#endif

/* 安全配置 */
#define HASH_ALGORITHM "sha256"
#define HASH_ITERATIONS 100000
#define SALT_LENGTH 16
#define HASH_LENGTH 32  /* SHA256 = 32 bytes */

/* 常量时间比较，防止时序攻击 */
static int secure_compare(const unsigned char *a, const unsigned char *b, size_t len) {
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

/* PBKDF2 密钥哈希 */
static int pbkdf2_hash(const char *password, const unsigned char *salt, 
                       int salt_len, int iterations, unsigned char *out_hash) {
    return PKCS5_PBKDF2_HMAC(
        password, strlen(password),
        salt, salt_len,
        iterations,
        EVP_sha256(),
        HASH_LENGTH,
        out_hash
    );
}

/* 生成随机盐值 */
static int generate_salt(unsigned char *salt, int len) {
    return RAND_bytes(salt, len);
}

/* Python 接口: hash_key(password, salt_hex) -> (hash_hex, salt_hex) */
static PyObject* py_hash_key(PyObject *self, PyObject *args) {
    const char *password;
    const char *salt_hex = NULL;
    unsigned char salt[SALT_LENGTH];
    unsigned char hash[HASH_LENGTH];
    char hash_hex[HASH_LENGTH * 2 + 1];
    char salt_hex_out[SALT_LENGTH * 2 + 1];
    
    if (!PyArg_ParseTuple(args, "s|s", &password, &salt_hex)) {
        return NULL;
    }
    
    /* 如果提供了盐值，解析它 */
    if (salt_hex != NULL) {
        /* 解析十六进制盐值 */
        for (int i = 0; i < SALT_LENGTH; i++) {
            unsigned int byte;
            if (sscanf(salt_hex + i * 2, "%2x", &byte) != 1) {
                PyErr_SetString(PyExc_ValueError, "Invalid salt format");
                return NULL;
            }
            salt[i] = (unsigned char)byte;
        }
    } else {
        /* 生成新盐值 */
        if (!generate_salt(salt, SALT_LENGTH)) {
            PyErr_SetString(PyExc_RuntimeError, "Failed to generate salt");
            return NULL;
        }
    }
    
    /* 将密码转换为大写 */
    size_t password_len = strlen(password);
    char *password_upper = (char *)malloc(password_len + 1);
    if (!password_upper) {
        PyErr_SetString(PyExc_MemoryError, "Failed to allocate memory");
        return NULL;
    }
    
    for (size_t i = 0; i < password_len; i++) {
        password_upper[i] = toupper((unsigned char)password[i]);
    }
    password_upper[password_len] = '\0';
    
    /* 计算 PBKDF2 哈希 */
    if (!pbkdf2_hash(password_upper, salt, SALT_LENGTH, HASH_ITERATIONS, hash)) {
        free(password_upper);
        PyErr_SetString(PyExc_RuntimeError, "PBKDF2 hash failed");
        return NULL;
    }
    
    free(password_upper);
    
    /* 转换为十六进制字符串 */
    for (int i = 0; i < HASH_LENGTH; i++) {
        sprintf(hash_hex + i * 2, "%02x", hash[i]);
    }
    hash_hex[HASH_LENGTH * 2] = '\0';
    
    for (int i = 0; i < SALT_LENGTH; i++) {
        sprintf(salt_hex_out + i * 2, "%02x", salt[i]);
    }
    salt_hex_out[SALT_LENGTH * 2] = '\0';
    
    return Py_BuildValue("(ss)", hash_hex, salt_hex_out);
}

/* Python 接口: verify_key(input_key, stored_hash, salt_hex) -> bool */
static PyObject* py_verify_key(PyObject *self, PyObject *args) {
    const char *input_key;
    const char *stored_hash_hex;
    const char *salt_hex;
    unsigned char salt[SALT_LENGTH];
    unsigned char input_hash[HASH_LENGTH];
    unsigned char stored_hash[HASH_LENGTH];
    
    if (!PyArg_ParseTuple(args, "sss", &input_key, &stored_hash_hex, &salt_hex)) {
        return NULL;
    }
    
    /* 解析存储的哈希 */
    for (int i = 0; i < HASH_LENGTH; i++) {
        unsigned int byte;
        if (sscanf(stored_hash_hex + i * 2, "%2x", &byte) != 1) {
            PyErr_SetString(PyExc_ValueError, "Invalid stored hash format");
            return NULL;
        }
        stored_hash[i] = (unsigned char)byte;
    }
    
    /* 解析盐值 */
    for (int i = 0; i < SALT_LENGTH; i++) {
        unsigned int byte;
        if (sscanf(salt_hex + i * 2, "%2x", &byte) != 1) {
            PyErr_SetString(PyExc_ValueError, "Invalid salt format");
            return NULL;
        }
        salt[i] = (unsigned char)byte;
    }
    
    /* 计算输入密钥的哈希 */
    if (!pbkdf2_hash(input_key, salt, SALT_LENGTH, HASH_ITERATIONS, input_hash)) {
        PyErr_SetString(PyExc_RuntimeError, "PBKDF2 hash failed");
        return NULL;
    }
    
    /* 常量时间比较 */
    int match = secure_compare(input_hash, stored_hash, HASH_LENGTH);
    
    if (match) {
        Py_RETURN_TRUE;
    } else {
        Py_RETURN_FALSE;
    }
}

/* Python 接口: generate_random_key(length, group_size) -> str */
static PyObject* py_generate_random_key(PyObject *self, PyObject *args) {
    int length = 100;
    int group_size = 4;
    
    if (!PyArg_ParseTuple(args, "|ii", &length, &group_size)) {
        return NULL;
    }
    
    if (length <= 0 || group_size <= 0) {
        PyErr_SetString(PyExc_ValueError, "Length and group_size must be positive");
        return NULL;
    }
    
    /* 生成随机字节 */
    unsigned char *random_bytes = (unsigned char *)malloc(length);
    if (!random_bytes) {
        PyErr_NoMemory();
        return NULL;
    }
    
    if (!RAND_bytes(random_bytes, length)) {
        free(random_bytes);
        PyErr_SetString(PyExc_RuntimeError, "Failed to generate random bytes");
        return NULL;
    }
    
    /* 字符集: A-Z, 0-9 (36个字符，只使用大写) */
    const char charset[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    int charset_size = sizeof(charset) - 1;
    
    /* 计算输出长度 */
    int num_groups = (length + group_size - 1) / group_size;
    int output_len = length + (num_groups - 1);  /* 字符 + 分隔符 */
    
    char *output = (char *)malloc(output_len + 1);
    if (!output) {
        free(random_bytes);
        PyErr_NoMemory();
        return NULL;
    }
    
    /* 生成密钥字符串 */
    int out_pos = 0;
    for (int i = 0; i < length; i++) {
        output[out_pos++] = charset[random_bytes[i] % charset_size];
        
        /* 添加分隔符 */
        if ((i + 1) % group_size == 0 && i < length - 1) {
            output[out_pos++] = '-';
        }
    }
    output[out_pos] = '\0';
    
    free(random_bytes);
    
    PyObject *result = PyUnicode_FromString(output);
    free(output);
    
    return result;
}

/* Python 接口: secure_delete_file(filepath) -> bool */
static PyObject* py_secure_delete_file(PyObject *self, PyObject *args) {
    const char *filepath;
    
    if (!PyArg_ParseTuple(args, "s", &filepath)) {
        return NULL;
    }
    
    FILE *f = fopen(filepath, "r+b");
    if (!f) {
        /* 文件不存在或无法打开 */
        Py_RETURN_FALSE;
    }
    
    /* 获取文件大小 */
    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    if (file_size <= 0) {
        fclose(f);
        Py_RETURN_TRUE;
    }
    
    /* 覆写3次 */
    unsigned char *buffer = (unsigned char *)malloc(file_size);
    if (!buffer) {
        fclose(f);
        PyErr_NoMemory();
        return NULL;
    }
    
    for (int pass = 0; pass < 3; pass++) {
        /* 生成随机数据 */
        if (!RAND_bytes(buffer, file_size)) {
            free(buffer);
            fclose(f);
            PyErr_SetString(PyExc_RuntimeError, "Failed to generate random data");
            return NULL;
        }
        
        /* 写入文件 */
        fseek(f, 0, SEEK_SET);
        if (fwrite(buffer, 1, file_size, f) != (size_t)file_size) {
            free(buffer);
            fclose(f);
            PyErr_SetString(PyExc_IOError, "Failed to write to file");
            return NULL;
        }
        
        /* 强制刷新到磁盘 */
        fflush(f);
#ifdef _WIN32
        FlushFileBuffers((HANDLE)_get_osfhandle(_fileno(f)));
#else
        fsync(fileno(f));
#endif
    }
    
    free(buffer);
    fclose(f);
    
    /* 删除文件 */
    if (remove(filepath) != 0) {
        Py_RETURN_FALSE;
    }
    
    Py_RETURN_TRUE;
}

/* 方法定义表 */
static PyMethodDef KeyVerifyMethods[] = {
    {"hash_key", py_hash_key, METH_VARARGS, 
     "Hash a key using PBKDF2. Args: (password, salt_hex=None). Returns: (hash_hex, salt_hex)"},
    {"verify_key", py_verify_key, METH_VARARGS,
     "Verify a key against stored hash. Args: (input_key, stored_hash_hex, salt_hex). Returns: bool"},
    {"generate_random_key", py_generate_random_key, METH_VARARGS,
     "Generate a cryptographically secure random key. Args: (length=100, group_size=4). Returns: str"},
    {"secure_delete_file", py_secure_delete_file, METH_VARARGS,
     "Securely delete a file by overwriting 3 times. Args: (filepath). Returns: bool"},
    {NULL, NULL, 0, NULL}
};

/* 模块定义 */
static struct PyModuleDef keyverifymodule = {
    PyModuleDef_HEAD_INIT,
    "_key_verify",
    "HunterHK key verification C extension - provides secure key hashing and verification",
    -1,
    KeyVerifyMethods
};

/* 模块初始化 */
PyMODINIT_FUNC PyInit__key_verify(void) {
    return PyModule_Create(&keyverifymodule);
}

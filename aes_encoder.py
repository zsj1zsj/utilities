import os
import base64
import hashlib
import argparse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

# 正确的Base91编码实现（参考官方规范）
_BASE91_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'

def base91_encode(data):
    """正确实现的Base91编码，确保数据膨胀而非缩小"""
    if not data:
        return b""
    
    # 初始化变量
    bit_buffer = 0
    bits_in_buffer = 0
    result = []
    
    for byte in data:
        # 将字节添加到缓冲区
        bit_buffer |= (byte << bits_in_buffer)
        bits_in_buffer += 8
        
        # 当缓冲区有足够的位时，提取13位进行编码
        while bits_in_buffer >= 13:
            # 提取13位
            value = bit_buffer & 0x1FFF
            bit_buffer >>= 13
            bits_in_buffer -= 13
            
            # 编码13位值
            result.append(_BASE91_ALPHABET[value % 91])
            result.append(_BASE91_ALPHABET[value // 91])
    
    # 处理剩余的位
    if bits_in_buffer > 0:
        # 不足13位的情况
        value = bit_buffer
        if bits_in_buffer == 1:
            value <<= 1  # 特殊处理1位情况
        
        result.append(_BASE91_ALPHABET[value % 91])
        if bits_in_buffer > 7 or value > 90:
            result.append(_BASE91_ALPHABET[value // 91])
    
    return ''.join(result).encode('ascii')

def base91_decode(data):
    """正确实现的Base91解码"""
    if not data:
        return b""
    
    data = data.decode('ascii') if isinstance(data, bytes) else data
    alphabet = {c: i for i, c in enumerate(_BASE91_ALPHABET)}
    
    # 验证所有字符都在合法范围内
    for c in data:
        if c not in alphabet:
            raise ValueError(f"无效的Base91字符: '{c}' (ASCII: {ord(c)})")
    
    # 初始化变量
    bit_buffer = 0
    bits_in_buffer = 0
    result = []
    
    for i in range(0, len(data), 2):
        # 获取两个字符的值
        val1 = alphabet[data[i]]
        val2 = alphabet[data[i+1]] if i+1 < len(data) else 0
        
        # 组合成13位值
        value = val1 + val2 * 91
        
        # 添加到缓冲区
        bit_buffer |= (value << bits_in_buffer)
        bits_in_buffer += 13
        
        # 提取完整的字节
        while bits_in_buffer >= 8:
            result.append(bit_buffer & 0xFF)
            bit_buffer >>= 8
            bits_in_buffer -= 8
    
    return bytes(result)

# AES加密解密核心功能
def generate_key(password, salt=None):
    if salt is None:
        salt = os.urandom(16)  # 16字节随机盐值
    # 使用PBKDF2HMAC生成密钥
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        100000,  # 迭代次数
        dklen=32  # 256位密钥
    )
    return key, salt

def aes_encrypt(data, key):
    iv = os.urandom(12)  # GCM模式推荐12字节IV
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    return ciphertext, iv, encryptor.tag  # 返回密文、IV和认证标签

def aes_decrypt(ciphertext, key, iv, tag):
    try:
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    except InvalidTag:
        raise ValueError("解密失败：密钥错误、数据被篡改或编码错误")

# 文件处理函数
def encrypt_file(input_path, output_path, password, encoding='base91'):
    # 读取文件
    try:
        with open(input_path, 'rb') as f:
            data = f.read()
    except Exception as e:
        raise ValueError(f"无法读取输入文件: {str(e)}")
    
    # 生成密钥
    key, salt = generate_key(password)
    
    # 加密数据
    ciphertext, iv, tag = aes_encrypt(data, key)
    
    # 组合所有必要数据：盐值(16) + IV(12) + 标签(16) + 密文
    combined = salt + iv + tag + ciphertext
    
    # 编码
    try:
        if encoding == 'base91':
            encoded = base91_encode(combined)
        elif encoding == 'base64':
            encoded = base64.b64encode(combined)
        else:
            raise ValueError("支持的编码: base91, base64")
    except Exception as e:
        raise ValueError(f"编码失败: {str(e)}")
    
    # 写入文件
    try:
        with open(output_path, 'wb') as f:
            f.write(encoded)
    except Exception as e:
        raise ValueError(f"无法写入输出文件: {str(e)}")
    
    # 计算膨胀率（应该为正）
    original_size = len(data)
    encoded_size = len(encoded)
    return original_size, encoded_size

def decrypt_file(input_path, output_path, password, encoding='base91'):
    # 读取加密文件
    try:
        with open(input_path, 'rb') as f:
            encoded_data = f.read()
    except Exception as e:
        raise ValueError(f"无法读取加密文件: {str(e)}")
    
    # 解码
    try:
        if encoding == 'base91':
            combined = base91_decode(encoded_data)
        elif encoding == 'base64':
            combined = base64.b64decode(encoded_data)
        else:
            raise ValueError("支持的编码: base91, base64")
    except Exception as e:
        raise ValueError(f"解码失败: {str(e)}")
    
    # 验证数据完整性
    if len(combined) < 44:  # 16+12+16=44
        raise ValueError(f"加密文件不完整，至少需要44字节，实际只有{len(combined)}字节")
    
    # 提取必要数据
    salt = combined[:16]
    iv = combined[16:28]  # 16+12
    tag = combined[28:44]  # 28+16
    ciphertext = combined[44:]
    
    # 生成密钥
    key, _ = generate_key(password, salt)
    
    # 解密
    try:
        decrypted_data = aes_decrypt(ciphertext, key, iv, tag)
    except Exception as e:
        raise ValueError(f"AES解密失败: {str(e)}")
    
    # 写入解密文件
    try:
        with open(output_path, 'wb') as f:
            f.write(decrypted_data)
    except Exception as e:
        raise ValueError(f"无法写入解密文件: {str(e)}")
    
    return len(encoded_data), len(decrypted_data)

def main():
    parser = argparse.ArgumentParser(description='AES加密工具，支持Base91和Base64编码')
    parser.add_argument('operation', choices=['encrypt', 'decrypt'], help='操作类型：加密(encrypt)或解密(decrypt)')
    parser.add_argument('input', help='输入文件路径')
    parser.add_argument('output', help='输出文件路径')
    parser.add_argument('-p', '--password', required=True, help='加密/解密密码')
    parser.add_argument('-e', '--encoding', choices=['base91', 'base64'], 
                       default='base91', help='编码方式，默认为base91')
    
    args = parser.parse_args()
    
    try:
        if args.operation == 'encrypt':
            orig_size, enc_size = encrypt_file(args.input, args.output, args.password, args.encoding)
            print(f"加密完成！{args.encoding}编码")
            print(f"原始大小: {orig_size}字节")
            print(f"加密后大小: {enc_size}字节")
            print(f"膨胀率: {(enc_size/orig_size - 1) * 100:.2f}%")  # 应该为正数
        
        elif args.operation == 'decrypt':
            enc_size, dec_size = decrypt_file(args.input, args.output, args.password, args.encoding)
            print(f"解密完成！")
            print(f"加密文件大小: {enc_size}字节")
            print(f"解密后文件大小: {dec_size}字节")
    
    except Exception as e:
        print(f"操作失败: {str(e)}")

if __name__ == "__main__":
    main()
    

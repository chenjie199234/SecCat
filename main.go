package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	var EorD string
	flag.StringVar(&EorD, "t", "", "decrypt or encrypt")
	flag.StringVar(&EorD, "type", "", "decrypt or encrypt")
	var FilePath string
	flag.StringVar(&FilePath, "f", "", "the decrypt or encrypt file path")
	flag.StringVar(&FilePath, "file", "", "the decrypt or encrypt file path")
	var OutDir string
	flag.StringVar(&OutDir, "o", "./", "the out put dir")
	flag.StringVar(&OutDir, "out", "./", "the out put dir")
	var Password string
	flag.StringVar(&Password, "p", "", "password,length >= 10 and < 32")
	flag.StringVar(&Password, "password", "", "password,length >= 10 and < 32")
	flag.Parse()
	if strings.ToLower(EorD) != "encrypt" && strings.ToLower(EorD) != "decrypt" {
		fmt.Println("unknown operation type,please use -h to see the help")
		return
	}
	if len(Password) < 10 || len(Password) >= 32 {
		fmt.Println("password length must >= 10 and < 32")
		return
	}
	if len(FilePath) == 0 {
		fmt.Println("missing the be encrypted or be decrypted file,please use -h to see the help")
		return
	}
	in, e := os.Open(FilePath)
	if e != nil {
		fmt.Println("can't read the file: ", FilePath, ",error: ", e.Error())
		return
	}
	ininfo, e := in.Stat()
	if e != nil {
		fmt.Println("can't get info from file: ", FilePath, ",error: ", e.Error())
		return
	}
	if !ininfo.Mode().IsRegular() {
		fmt.Println(FilePath, " is not a regular file")
		return
	}
	if finfo, e := os.Lstat(OutDir); e != nil {
		fmt.Println("can't get info from dir: ", OutDir, ",error: ", e.Error())
		return
	} else if !finfo.IsDir() {
		fmt.Println(OutDir, " is not a dir")
		return
	}
	inname := filepath.Base(in.Name())
	if EorD == "encrypt" {
		out, e := os.OpenFile(OutDir+"/"+inname+".sec", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			fmt.Println("can't create file: ", inname, ".sec in dir: ", OutDir, ",error:", e.Error())
			return
		}
		success := encrypt(in, out, []byte(Password))
		out.Close()
		if !success {
			os.Remove(OutDir + "/" + inname + ".sec")
		}
	} else {
		//decode metadata
		if ininfo.Size() <= 2 {
			fmt.Println("file: ", inname, " is broken or it is not an encrypted file ")
			return
		}
		l := make([]byte, 2)
		n, e := in.ReadAt(l, ininfo.Size()-2)
		if e != nil {
			fmt.Println("read file: ", inname, " failed,error: ", e.Error())
			return
		}
		if n != 2 {
			fmt.Println("file: ", inname, " be broken at the same time we read")
			return
		}
		mdlen := binary.BigEndian.Uint16(l)
		if ininfo.Size() < int64(mdlen)+2 {
			fmt.Println("file: ", inname, " is broken or it is not an encrypted file")
			return
		}
		mdstr := make([]byte, mdlen)
		n, e = in.ReadAt(mdstr, ininfo.Size()-int64(mdlen)-2)
		if e != nil {
			fmt.Println("read file: ", inname, " failed,error: ", e.Error())
			return
		}
		if n != int(mdlen) {
			fmt.Println("file: ", inname, " be broken at the same time we read")
			return
		}
		md := &Metadata{}
		if e := json.Unmarshal(mdstr, md); e != nil {
			fmt.Println("file: ", inname, " is broken or it is not an encrypted file")
			return
		}
		if len(md.FileName) == 0 || len(md.IV) != 16 || len(md.Nonce) != 12 || len(md.HMac) != 32 {
			fmt.Println("file: ", inname, " is broken or it is not an encrypted file")
			return
		}
		out, e := os.OpenFile(OutDir+"/"+md.FileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			fmt.Println("can't create output file")
			return
		}
		success := decrypt(io.LimitReader(in, ininfo.Size()-int64(mdlen)-2), out, md, []byte(Password), inname)
		out.Close()
		if !success {
			os.Remove(OutDir + "/" + md.FileName)
		}
	}
}

type Metadata struct {
	FileName string
	Nonce    []byte
	Key      []byte
	IV       []byte
	HMac     []byte
}

func encrypt(in, out *os.File, password []byte) bool {
	key := make([]byte, 64)
	rand.Read(key)
	iv := make([]byte, 16)
	rand.Read(iv)
	block, _ := aes.NewCipher(key[:32])
	ctr := cipher.NewCTR(block, iv)
	h := hmac.New(sha256.New, key[32:])
	writer := io.MultiWriter(out, h)
	buf := make([]byte, 64*1024) //64k
	for {
		n, err := in.Read(buf)
		if n > 0 {
			tmp := make([]byte, n)
			ctr.XORKeyStream(tmp, buf[:n])
			if _, e := writer.Write(tmp); e != nil {
				fmt.Println("write file: ", filepath.Base(out.Name()), " failed,error: ", e.Error())
				return false
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Println("read file: ", filepath.Base(in.Name()), " failed,error: ", err.Error())
			return false
		}
	}

	password = padding(password, 32)
	newblock, _ := aes.NewCipher(password)
	aead, _ := cipher.NewGCM(newblock)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	md := &Metadata{
		FileName: filepath.Base(in.Name()),
		Nonce:    nonce,
		Key:      aead.Seal(nil, nonce, key, nil),
		IV:       iv,
		HMac:     h.Sum(nil),
	}
	d, _ := json.Marshal(md)
	d = binary.BigEndian.AppendUint16(d, uint16(len(d)))
	if _, e := out.Write(d); e != nil {
		fmt.Println("write file: ", filepath.Base(out.Name()), " failed,error: ", e.Error())
		return false
	}
	return true
}
func decrypt(in io.Reader, out *os.File, md *Metadata, password []byte, inname string) bool {
	password = padding(password, 32)
	block, _ := aes.NewCipher(password)
	aead, _ := cipher.NewGCM(block)
	key, e := aead.Open(nil, md.Nonce, md.Key, nil)
	if e != nil {
		fmt.Println("decrypt failed,error: ", e.Error())
		return false
	}
	if len(key) != 64 {
		//this is impossible
		fmt.Println("your password and file's origin content has been leaked,file's current content maybe modified and it is unreliable")
		return false
	}

	newblock, _ := aes.NewCipher(key[:32])
	ctr := cipher.NewCTR(newblock, md.IV)
	h := hmac.New(sha256.New, key[32:])
	reader := io.TeeReader(in, h)
	buf := make([]byte, 64*1024) //64k
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			tmp := make([]byte, n)
			ctr.XORKeyStream(tmp, buf[:n])
			if _, e := out.Write(tmp); e != nil {
				fmt.Println("write file: ", filepath.Base(out.Name()), " failed,error: ", e.Error())
				return false
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Println("read file: ", inname, " failed,error: ", err.Error())
			return false
		}
	}
	if !hmac.Equal(h.Sum(nil), md.HMac) {
		fmt.Println("file: ", inname, " is broken")
		return false
	}
	return true
}

// PKCS#7
func padding(origin []byte, size uint8) []byte {
	padding := int(size) - len(origin)%int(size)
	return append(origin, bytes.Repeat([]byte{byte(padding)}, padding)...)
}

// PKCS#7
func unpadding(origin []byte, size uint8) []byte {
	length := len(origin)
	unpadding := uint8(origin[length-1])
	if unpadding > size {
		return nil
	}
	return origin[:(length - int(unpadding))]
}

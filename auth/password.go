package auth

import (
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/pyke369/golang-support/file"
	"github.com/pyke369/golang-support/uhash"
	"github.com/pyke369/golang-support/ustr"
	a2 "golang.org/x/crypto/argon2"
	bc "golang.org/x/crypto/bcrypt"
	pb "golang.org/x/crypto/pbkdf2"
)

var (
	sets = []string{
		`abcdefghijklmnopqrstuvwxyz`,
		`ABCDEFGHIJKLMNOPQRSTUVWXYZ`,
		`0123456789`,
		` ,-._`,
		`!$&*@`,
		`"#%'()+/:;<=>?[\]^` + "`" + `{|}~`,
	}
	seqs = [][]rune{
		[]rune("abcdefghijklmnopqrstuvwxyz"),
		[]rune("0123456789"),
		[]rune("qwertyuiop"),
		[]rune("asdfghjkl"),
		[]rune("zxcvbnm"),
		[]rune("azertyuiop"),
		[]rune("qsdfghjklm"),
		[]rune("wxcvbn"),
	}
	accept = make(chan struct{}, max(1, runtime.NumCPU()/2))

	// see https://akkadia.org/drepper/SHA-crypt.txt
	cryptMatcher = regexp.MustCompile(`^[./0-9A-Za-z]{8,22}$`)
	cryptBase64  = base64.NewEncoding("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz").WithPadding(base64.NoPadding)
)

func init() {
	count := len(seqs)
	for index := 0; index < count; index++ {
		seqs = append(seqs, []rune(ustr.Reverse(string(seqs[index]))))
	}
}

func crypt512(in, salt string, rounds int) (out string, err error) {
	if len(in) > 128 {
		return "", errors.New("auth: password is too long")
	}
	if rounds <= 0 {
		return "", errors.New("auth: invalid rounds parameter")
	}
	rounds = min(999999999, max(1000, rounds))

	salt = strings.TrimSpace(salt)
	if salt == "" {
		value := make([]byte, 12)
		if _, err := rand.Read(value); err != nil {
			panic("auth: entropy source failure")
		}
		salt = cryptBase64.EncodeToString(value)

	} else if !cryptMatcher.MatchString(salt) || len(salt) > 16 {
		return "", errors.New("auth: invalid salt")
	}
	out = "$6$"
	if rounds != 5000 {
		out += "rounds=" + strconv.Itoa(rounds) + "$"
	}
	out += salt + "$"

	// digest B (steps 4-8)
	key, bsalt, length := []byte(in), []byte(salt), len(in)
	hash := sha512.New() // 4
	hash.Write(key)      // 5
	hash.Write(bsalt)    // 6
	hash.Write(key)      // 7
	B := hash.Sum(nil)   // 8

	// digest A (steps 1-3 + 9-12)
	hash.Reset()                                 // 1
	hash.Write(key)                              // 2
	hash.Write(bsalt)                            // 3
	for index := 0; index < length/64; index++ { // 9
		hash.Write(B)
	}
	if remaining := length % 64; remaining != 0 { // 10
		hash.Write(B[:remaining])
	}
	for bit := length; bit > 0; bit >>= 1 { // 11
		if bit%2 == 0 {
			hash.Write(key)

		} else {
			hash.Write(B)
		}
	}
	A := hash.Sum(nil) // 12

	// digest DP (steps 13-15)
	hash.Reset()                              // 13
	for index := 0; index < length; index++ { // 14
		hash.Write(key)
	}
	DP := hash.Sum(nil) // 15

	// sequence P (step 16)
	P := []byte{}
	for index := 0; index < length/64; index++ { // 16a
		P = append(P, DP...)
	}
	if remaining := length % 64; remaining != 0 { // 16b
		P = append(P, DP[:remaining]...)
	}

	// digest DS (steps 17-19)
	hash.Reset()                                    // 17
	for index := 0; index < 16+int(A[0]); index++ { // 18
		hash.Write(bsalt)
	}
	DS := hash.Sum(nil) // 19

	// sequence S (step 20)
	S := []byte{}
	length = len(salt)
	for index := 0; index < length/64; index++ { // 20a
		S = append(S, DS...)
	}
	if remaining := length % 64; remaining != 0 { // 20b
		S = append(S, DS[:remaining]...)
	}

	// digest C (step 21)
	for index := 0; index < rounds; index++ {
		hash.Reset() // 21a
		if index%2 != 0 {
			hash.Write(P) // 21b

		} else {
			hash.Write(A) // 21c
		}
		if index%3 != 0 {
			hash.Write(S) // 21d
		}
		if index%7 != 0 {
			hash.Write(P) // 21e
		}
		if index%2 != 0 {
			hash.Write(A) // 21f

		} else {
			hash.Write(P) // 21g
		}
		copy(A, hash.Sum(nil)) // 21h
	}

	// digest C special base64 encoding
	C := []byte(cryptBase64.EncodeToString([]byte{
		A[0], A[21], A[42], A[22], A[43], A[1], A[44], A[2], A[23], A[3], A[24], A[45], A[25], A[46], A[4], A[47],
		A[5], A[26], A[6], A[27], A[48], A[28], A[49], A[7], A[50], A[8], A[29], A[9], A[30], A[51], A[31], A[52],
		A[10], A[53], A[11], A[32], A[12], A[33], A[54], A[34], A[55], A[13], A[56], A[14], A[35], A[15], A[36], A[57],
		A[37], A[58], A[16], A[59], A[17], A[38], A[18], A[39], A[60], A[40], A[61], A[19], A[62], A[20], A[41], 0, 0, A[63],
	}))
	for index := 0; index < len(C); index += 4 {
		C[index], C[index+3] = C[index+3], C[index]
		C[index+1], C[index+2] = C[index+2], C[index+1]
	}
	return out + string(C[:86]), nil
}

func pbkdf2(in, salt string, hash, iter, length int) (out string, err error) {
	if len(in) > 128 {
		return "", errors.New("auth: password is too long")
	}
	if iter <= 0 {
		return "", errors.New("auth: invalid iter parameter")
	}
	iter = min(2000000, max(210000, iter))
	if length < 12 {
		return "", errors.New("auth: invalid key length")
	}

	var bsalt, value []byte

	salt = strings.TrimSpace(salt)
	if salt == "" {
		bsalt = make([]byte, 16)
		if _, err := rand.Read(bsalt); err != nil {
			panic("auth: entropy source failure")
		}
		salt = base64.RawStdEncoding.EncodeToString(bsalt)

	} else {
		value, err := base64.RawStdEncoding.DecodeString(salt)
		if err != nil || len(value) < 16 {
			return "", errors.New("auth: invalid salt")
		}
		bsalt = value
	}

	switch hash {
	case 256:
		value = pb.Key([]byte(in), bsalt, iter, length, sha256.New)

	case 512:
		value = pb.Key([]byte(in), bsalt, iter, length, sha512.New)

	default:
		return "", errors.New("auth: invalid hash algorithm")
	}

	return "$pbkdf2-sha" + strconv.Itoa(hash) + "$" + strconv.Itoa(iter) + "$" + salt + "$" + base64.RawStdEncoding.EncodeToString(value), nil
}

func PBKDF2(in, salt string) (out string, err error) {
	return pbkdf2(in, salt, 256, 600000, 32)
}

func bcrypt(in string, cost int) (out string, err error) {
	if len(in) > 72 {
		return "", errors.New("auth: password is too long")
	}
	if cost <= 0 {
		return "", errors.New("auth: invalid cost parameter")
	}
	cost = min(15, max(4, cost))

	value, err := bc.GenerateFromPassword([]byte(in), cost)
	if err != nil {
		return "", err
	}

	return string(value), nil
}

func Bcrypt(in string) (out string, err error) {
	return bcrypt(in, 12)
}

func argon2(in, salt string, memory, cost, threads int) (out string, err error) {
	if len(in) > 128 {
		return "", errors.New("auth: password is too long")
	}
	if memory <= 0 {
		return "", errors.New("auth: invalid memory parameter")
	}
	if cost <= 0 {
		return "", errors.New("auth: invalid cost parameter")
	}
	if threads <= 0 {
		return "", errors.New("auth: invalid threads parameter")
	}
	memory = min(256<<10, max(8<<10, memory))
	cost = min(8, max(1, cost))
	threads = min(4, max(1, threads))

	var bsalt []byte

	salt = strings.TrimSpace(salt)
	if salt == "" {
		bsalt = make([]byte, 16)
		if _, err := rand.Read(bsalt); err != nil {
			panic("auth: entropy source failure")
		}
		salt = base64.RawStdEncoding.EncodeToString(bsalt)

	} else {
		value, err := base64.RawStdEncoding.DecodeString(salt)
		if err != nil || len(value) < 8 || len(value) > 16 {
			return "", errors.New("auth: invalid salt")
		}
		bsalt = value
	}

	return "$argon2id$v=19" + "$m=" + strconv.Itoa(memory) + ",t=" + strconv.Itoa(cost) + ",p=" + strconv.Itoa(threads) + "$" + salt +
		"$" + base64.RawStdEncoding.EncodeToString(a2.IDKey([]byte(in), bsalt, uint32(cost), uint32(memory), uint8(threads), 32)), nil
}

func Argon2(in, salt string) (out string, err error) {
	return argon2(in, salt, 19<<10, 2, 1)
}

func Password(in string, values []string) (entry string, err error) {
	parts := strings.SplitN(in, ":", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", errors.New("auth: invalid parameter")
	}
	login, password := strings.TrimSpace(parts[0]), parts[1]
	if len(login) > 64 {
		return "", errors.New("auth: login is too long")
	}
	if len(values) > 1<<10 {
		return "", errors.New("auth: too many values")
	}

	select {
	case accept <- struct{}{}:

	case <-time.After(2 * time.Second):
		return "", os.ErrDeadlineExceeded
	}

	kdf, start := false, time.Now()
	defer func() {
		<-accept
		if !kdf {
			_ = bc.CompareHashAndPassword([]byte("$2a$12$tnojqzwsUO4S6hKZ9Nu8UuEKQe9ASdF6WO4A0TYCYOcTouWsLJ24W"), []byte(password))
		}
		if err != nil {
			floor := 500 * time.Millisecond
			if wait := floor - time.Since(start); wait > 0 {
				time.Sleep(wait)
			}
		}
	}()

	for _, value := range values {
		parts := strings.Split(value, ":")
		if len(parts) < 2 {
			continue
		}
		parts[0] = strings.TrimSpace(parts[0])
		if len(parts[0]) > 64 {
			continue
		}
		check := parts[1]
		if check == "!" || check == "*" {
			continue
		}
		lhash, chash := uhash.Sum256([]byte(login)), uhash.Sum256([]byte(parts[0]))
		if subtle.ConstantTimeCompare(lhash[:], chash[:]) == 0 {
			continue
		}
		parts[1] = "*"
		entry = strings.Join(parts, ":")

		if parts := strings.Split(check, "$"); len(parts) >= 4 && parts[0] == "" && parts[2] != "" && parts[3] != "" {
			switch parts[1] {
			case "6":
				if fips140.Enabled() {
					continue
				}
				rounds, salt := 5000, parts[2]
				if len(parts) > 4 && strings.HasPrefix(parts[2], "rounds=") {
					value, err := strconv.Atoi(parts[2][7:])
					if err != nil || value < 0 {
						continue
					}
					rounds, salt = value, parts[3]
				}
				if rounds >= 100000 && rounds <= 200000 {
					if encrypted, err := crypt512(password, salt, rounds); err == nil {
						kdf = true
						if subtle.ConstantTimeCompare([]byte(encrypted), []byte(check)) == 1 {
							return entry, nil
						}
					}
				}

			case "pbkdf2-sha256", "pbkdf2-sha512":
				if len(parts) != 5 || parts[4] == "" {
					continue
				}
				if iter, err := strconv.Atoi(parts[2]); err == nil {
					hash := 256
					if parts[1] == "pbkdf2-sha512" {
						hash = 512
					}
					if iter <= 1000000 && ((hash == 256 && iter >= 600000) || (hash == 512 && iter >= 210000)) {
						if value, err := base64.RawStdEncoding.DecodeString(parts[4]); err == nil && len(value) >= 16 && len(value) <= 64 {
							if encrypted, err := pbkdf2(password, parts[3], hash, iter, len(value)); err == nil {
								kdf = true
								if subtle.ConstantTimeCompare([]byte(encrypted), []byte(check)) == 1 {
									return entry, nil
								}
							}
						}
					}
				}

			case "2a", "2b":
				if fips140.Enabled() {
					continue
				}
				if len(password) > 72 {
					continue
				}
				if cost, err := bc.Cost([]byte(check)); err == nil && cost >= 10 && cost <= 12 {
					kdf = true
					if bc.CompareHashAndPassword([]byte(check), []byte(password)) == nil {
						return entry, nil
					}
				}

			case "argon2id":
				if fips140.Enabled() || len(parts) != 6 || parts[2] != "v=19" || parts[4] == "" || parts[5] == "" {
					continue
				}
				memory, cost, threads := 0, 0, 0
				for _, part := range strings.Split(parts[3], ",") {
					part = strings.TrimSpace(part)
					switch {
					case strings.HasPrefix(part, "m="):
						if value, err := strconv.Atoi(strings.TrimPrefix(part, "m=")); err == nil {
							memory = value
						}

					case strings.HasPrefix(part, "t="):
						if value, err := strconv.Atoi(strings.TrimPrefix(part, "t=")); err == nil {
							cost = value
						}

					case strings.HasPrefix(part, "p="):
						if value, err := strconv.Atoi(strings.TrimPrefix(part, "p=")); err == nil {
							threads = value
						}
					}
				}

				if memory >= 19<<10 && memory <= 32<<10 && cost >= 2 && cost <= 4 && threads >= 1 && threads <= 2 {
					if encrypted, err := argon2(password, parts[4], memory, cost, threads); err == nil {
						kdf = true
						if subtle.ConstantTimeCompare([]byte(encrypted), []byte(check)) == 1 {
							return entry, nil
						}
					}
				}
			}
		}

		break
	}

	return "", errors.New("invalid credentials")
}

func PasswordFile(in, path string) (entry string, err error) {
	lines, err := file.Read(path, map[string]any{"mode": 0o077, "options": "empty comment trim"})
	if err != nil {
		return "", err
	}

	return Password(in, lines)
}

func passwordContains(runes, seq []rune, start int) (offset, length int) {
	for start < len(runes)-2 {
		sindex := 0
		for sindex < len(seq) {
			if seq[sindex] == runes[start] {
				break
			}
			sindex++
		}
		if sindex < len(seq) {
			matched, rindex := 1, start+1
			sindex++
			for rindex < len(runes) && sindex < len(seq) {
				if seq[sindex] == runes[rindex] {
					matched++

				} else {
					break
				}
				rindex++
				sindex++
			}
			if matched > 2 {
				return start, matched
			}
		}
		start++
	}

	return
}

func passwordPrune(runes, seq []rune) []rune {
	start := 0
	for {
		offset, length := passwordContains(runes, seq, start)
		if length < 3 {
			break
		}
		copy(runes[offset+2:], runes[offset+length:])
		runes = runes[:len(runes)-(length-2)]
		start = offset
	}

	return runes
}

func PasswordEntropy(in string, extra ...[]string) (entropy float64, pass bool) {
	runes := []rune(in)
	if len(runes) > 128 {
		runes = runes[:128]
		in = string(runes)
	}

	pool, chars, contains := 0, map[rune]struct{}{}, make([]bool, len(sets))
	for _, char := range in {
		chars[char] = struct{}{}
	}
	for char := range chars {
		match := false
		for set := 0; set < len(sets); set++ {
			if strings.ContainsRune(sets[set], char) {
				contains[set], match = true, true
				break
			}
		}
		if !match {
			pool++
		}
	}
	for set, contain := range contains {
		if contain {
			pool += len(sets[set])
		}
	}

	for index := 2; index < len(runes); {
		if runes[index] == runes[index-1] && runes[index-1] == runes[index-2] {
			copy(runes[index:], runes[index+1:])
			runes = runes[:len(runes)-1]

		} else {
			index++
		}
	}
	for _, seq := range seqs {
		runes = passwordPrune(runes, seq)
	}
	if len(extra) != 0 {
		for _, seq := range extra[0][:min(16, len(extra[0]))] {
			runes = passwordPrune(runes, []rune(seq))
			runes = passwordPrune(runes, []rune(ustr.Reverse(seq)))
		}
	}

	if pool <= 1 {
		return 0, false
	}
	entropy = float64(len(runes)) * math.Log2(float64(pool))

	return entropy, entropy >= 65.0
}

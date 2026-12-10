package listener

import (
	"EasierConnect/core"
	"EasierConnect/core/config"
	"EasierConnect/parser"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	REGEXP "regexp"
	"runtime"
	"strconv"
	"time"

	"encoding/hex"

	"fmt"
	"strings"

	"log"
	"net/http"
)

type Env_ struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	regexp     *REGEXP.Regexp
}

type ECAgentResult_ struct {
	server string
	port   string
	twfID  string
}

var Env Env_
var ECAgentResult ECAgentResult_
var ECAgentPort int

/** This is a quick implementation of ECAgent listener protocol
 */

func HelloServer(w http.ResponseWriter, req *http.Request) {
	reqMap := make(map[string]string)
	log.Printf("Simple ECAgent #> ClientRequest: %s \n", req.RequestURI)

	if req.RequestURI == "/ECAgent/" {
		_, err := w.Write([]byte("Init ECAgent env successfully. You can login to vpn now."))
		if err != nil {
			panic(err)
		}
		return
	}

	constructRespon := func(operate, result, message, debug string) string {
		return "(\"{\\\"type\\\":\\\"" + operate + "\\\",\\\"result\\\":\\\"" + result + "\\\",\\\"message\\\":\\\"" + message + "\\\",\\\"debug\\\":\\\"" + debug + "\\\"}\");"
	}

	form := Env.regexp.FindAllString(req.RequestURI, -1)

	for _, ent := range form {
		entry := strings.Split(ent, "=")
		reqMap[entry[0]] = entry[1]

		if core.DebugDump {
			fmt.Printf("request > %s\n", ent)
		}
	}

	response := strings.Builder{}

	action := reqMap["op"]
	//token := reqMap["token"]
	//Guid := reqMap["Guid"]
	callback := reqMap["callback"]

	response.WriteString(callback)

	//TODO:: Optimize & reformat
	switch {
	case action == "InitECAgent":
		response.WriteString(constructRespon(action, "1", "", "CSCM_EXIST, init ok"))
		break
	case action == "GetEncryptKey":
		//https://github.com/creationix/jsbn/blob/master/README.md

		modulus := fmt.Sprintf("%02X", Env.publicKey.N)
		response.WriteString(constructRespon(action, modulus, "", "CSCM_EXIST, init ok"))
		break
	case action == "DoConfigure":
		/*
		   op=DoConfigure
		   arg1=
		   token= hex_md5(session + '__md5_salt_for_ecagent_session__')
		   Guid=
		   callback=EA_cbxxxxx
		*/
		arg1 := reqMap["arg1"]

		Configure := strings.Split(arg1, "%20")

		switch Configure[0] {
		case "SET":
			switch Configure[1] {
			case "SERVADDR":
				server := Configure[2]
				port := Configure[3]

				ECAgentResult.server = server
				ECAgentResult.port = port

				log.Printf("server: %s port: %s\n", server, port)

				break
			case "TWFID":
				EncryptedTwfIDHex := Configure[2]

				EncryptedTwfID, err := hex.DecodeString(EncryptedTwfIDHex)
				if err != nil {
					fmt.Println(err)
				}

				DecryptedTwfid, err := rsa.DecryptPKCS1v15(rand.Reader, Env.privateKey, EncryptedTwfID)
				if err != nil {
					fmt.Println(err)
				}

				if ECAgentResult.twfID == "" {
					ECAgentResult.twfID = string(DecryptedTwfid[:])

					log.Printf("Encrypted twfid: %s \n", EncryptedTwfIDHex)
					log.Printf("Decrypted twfid: %s \n", ECAgentResult.twfID)

					go startClient(ECAgentResult)
				}
				break
			}
		}

		response.WriteString(constructRespon(action, "1", "", ""))
		break
	case action == "CheckProxySetting":
		response.WriteString(constructRespon(action, "-1", "", ""))
		break
	case action == "TestProxyServer":
		response.WriteString(constructRespon(action, "-1", "", ""))
		break
	case action == "GetConfig":
		//op=GetConfig&arg1=1&token=&Guid=&callback=EA_cbxxxxx

		if reqMap["arg1"] == "1" {
			conf := config.Conf{}
			_, ok := parser.ParseXml(&conf, ECAgentResult.server, config.PathConf, ECAgentResult.twfID)

			confWeb := config.ConfWeb{Conf: conf}

			if ok {
				result, err := json.Marshal(confWeb)
				if err != nil {
					fmt.Println("Cannot convert Json.", err)
					return
				}

				replacementMap := map[string]string{}

				sh1t := strings.ReplaceAll(strings.ReplaceAll(string(result), "\\", "\\\\"), "\"", "\\\"")

				for from, to := range replacementMap {
					sh1t = strings.ReplaceAll(sh1t, from, to)
				}

				response.WriteString("(\"" + sh1t + "\");")
			} else {
				response.WriteString("(\"" + "\");")
			}
		} else if reqMap["arg1"] == "2" {
			res := config.Resource{}
			_, ok := parser.ParseXml(&res, ECAgentResult.server, config.PathRlist, ECAgentResult.twfID)

			ResourceList := config.ResourceWeb{Resource: res}

			if ok {
				result, err := json.Marshal(ResourceList)
				if err != nil {
					fmt.Println("Cannot convert Json.", err)
					return
				}

				replacementMap := map[string]string{
					"ID":             "id",
					"Name":           "name",
					"Type":           "type",
					"Proto":          "proto",
					"Svc":            "svc",
					"Host":           "host",
					"Port":           "port",
					"EnableDisguise": "enable_disguise",
					"Note":           "note",
					"Attr":           "attr",
					"AppPath":        "app_path",
					"RcGrpID":        "rc_grp_id",
					"RcLogo":         "rc_logo",
					"Authorization":  "authorization",
					"AuthSpID":       "auth_sp_id",
					"Selectid":       "selectid",
				}

				sh1t := strings.ReplaceAll(strings.ReplaceAll(string(result), "\\", "\\\\"), "\"", "\\\"")

				for from, to := range replacementMap {
					sh1t = strings.ReplaceAll(sh1t, from, to)
				}

				response.WriteString("(\"" + sh1t + "\");")
			} else {
				response.WriteString("(\"" + "\");")
			}
		}
		break
	case action == "CheckReLogin":
		response.WriteString(constructRespon(action, "1", "", ""))
		break
	case action == "UpdateControls":
		response.WriteString(constructRespon(action, "1", "", ""))
		break
	case action == "DoQueryService":
		//TODO:: handle diff types
		response.WriteString(constructRespon(action, "26", "", ""))
		break
	case action == "StartService":
		response.WriteString(constructRespon(action, "1", "", ""))
		break
	case action == "doXmlConfigure":
		response.WriteString(constructRespon(action, "1", "", ""))
		break
	case action == "__check_alive__":
		response.Reset()
		response.WriteString("e(\"1\");")
		break
	default:
		log.Printf("Unknown action %s\n", action)
	}

	w.Header().Set("Content-Type", "text/javascript; charset=UTF-8")

	if core.DebugDump {
		fmt.Printf("response > %s \n", response.String())
	}

	_, err := w.Write([]byte(response.String()))
	if err != nil {
		return
	}
}

func startClient(config ECAgentResult_) {
	port, err := strconv.Atoi(config.port)
	if err != nil {
		log.Fatal("Cannot parse port!")
	}

	log.Printf("Starting Client ..... \n")

	core.StartClient(config.server, port, "", "", config.twfID)
}

/*
*
generate Pkcs1 keys (to decrypt the twfID from javascript's request)
*/
func generateKey() {
	var err error
	// generate private key
	Env.privateKey, err = rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		log.Fatal("Failed generating private key")
	}

	go Env.privateKey.Precompute()
	// validate private key
	err = Env.privateKey.Validate()
	if err != nil {
		log.Fatal("Failed validating private key")
	}

	Env.publicKey = &Env.privateKey.PublicKey
}

func initRegExp() {
	var err error
	Env.regexp, err = REGEXP.Compile("[a-zA-Z0-9]*=[a-zA-Z0-9_.%]*")

	if err != nil {
		log.Fatal(err)
		return
	}
}

/*
*
Load or create the persistent certificate used by the local ECAgent server.
*/
func generateServerCert() (string, string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", "", fmt.Errorf("find user config directory: %w", err)
	}

	configDir = filepath.Join(configDir, "EasierConnect")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return "", "", fmt.Errorf("create ECAgent config directory: %w", err)
	}
	if err := os.Chmod(configDir, 0700); err != nil {
		return "", "", fmt.Errorf("secure ECAgent config directory permissions: %w", err)
	}

	certPath := filepath.Join(configDir, "ecagent.crt")
	keyPath := filepath.Join(configDir, "ecagent.key")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	certExists := certErr == nil
	keyExists := keyErr == nil
	if certErr != nil && !os.IsNotExist(certErr) {
		return "", "", fmt.Errorf("check ECAgent certificate: %w", certErr)
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return "", "", fmt.Errorf("check ECAgent private key: %w", keyErr)
	}

	if certExists != keyExists {
		return "", "", fmt.Errorf("incomplete ECAgent certificate pair in %s; remove both ecagent.crt and ecagent.key to regenerate it", configDir)
	}
	if certExists {
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return "", "", fmt.Errorf("load persistent ECAgent certificate (remove both ecagent.crt and ecagent.key to regenerate and trust it again): %w", err)
		}
		if err := os.Chmod(keyPath, 0600); err != nil {
			return "", "", fmt.Errorf("secure ECAgent private key permissions: %w", err)
		}
		return certPath, keyPath, nil
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("generate ECAgent private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("generate ECAgent certificate serial number: %w", err)
	}

	x509temple := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "EasierConnect local ECAgent"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(10, 0, 0),

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,

		IsCA:        false,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	cert, err := x509.CreateCertificate(rand.Reader, &x509temple, &x509temple, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", "", fmt.Errorf("create ECAgent certificate: %w", err)
	}

	buffer := &bytes.Buffer{}
	err = pem.Encode(buffer, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
	if err != nil {
		return "", "", fmt.Errorf("encode ECAgent certificate: %w", err)
	}
	certPEM := append([]byte(nil), buffer.Bytes()...)
	buffer.Reset()

	certPrivKey := x509.MarshalPKCS1PrivateKey(privateKey)

	err = pem.Encode(buffer, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: certPrivKey})
	if err != nil {
		return "", "", fmt.Errorf("encode ECAgent private key: %w", err)
	}
	keyPEM := buffer.Bytes()

	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", fmt.Errorf("save ECAgent private key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		_ = os.Remove(keyPath)
		return "", "", fmt.Errorf("save ECAgent certificate: %w", err)
	}

	return certPath, keyPath, nil
}

func checkPort() {
	ECAgentPort = 54530
	Ports := []int{54530, 54541, 54552, 54563, 54574, 54585, 54596, 54607}
	/* available ports: 54530, 54541, 54552, 54563, 54574, 54585, 54596, 54607
	 */

	log.Printf("Checking available port...")

	for index, port := range Ports {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%v", port))
		// Listen returns a nil listener on error, so close it only on success.
		if err == nil {
			ln.Close()
			ECAgentPort = port
			break
		}

		if index == 7 {
			log.Fatal("Cannot find available port!")
		}
	}
}

func StartECAgent() {
	Env = Env_{}
	ECAgentResult = ECAgentResult_{}

	checkPort()
	initRegExp()
	generateKey()

	certFile, keyFile, err := generateServerCert()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ECAgent certificate: %s (trust this certificate permanently in Firefox once)", certFile)

	go func() {
		<-time.After(500 * time.Millisecond)
		url := fmt.Sprintf("https://127.0.0.1:%v/ECAgent/", ECAgentPort)

		switch runtime.GOOS {
		case "windows":
			err := exec.Command("cmd", "/c", "start", url).Run()
			if err != nil {
				panic(err)
			}
		case "darwin":
			err := exec.Command("open", url).Run()
			if err != nil {
				panic(err)
			}
		default:
			err := exec.Command("xdg-open", url).Run()
			if err != nil {
				panic(err)
			}
		}
	}()

	log.Printf(fmt.Sprintf("ECAgent is Listening on %v. (EXPERIMENT)\n", ECAgentPort))

	//TODO:: Handle port in use error
	http.HandleFunc("/ECAgent/", HelloServer)
	if err := http.ListenAndServeTLS(fmt.Sprintf("127.0.0.1:%v", ECAgentPort), certFile, keyFile, nil); err != nil {
		log.Fatal("ListenAndServe: ", err)
	}
}

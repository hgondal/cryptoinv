import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
public class Client {
  void run() throws Exception {
    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(1024);
    Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
  }
}

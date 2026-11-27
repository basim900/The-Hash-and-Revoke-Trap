// Verifies every test vector with jjwt and nimbus-jose-jwt.
// Usage: java -cp "libs/*" Audit.java <vectors dir>
import java.nio.file.*; import java.security.*; import java.security.interfaces.*; import java.security.spec.X509EncodedKeySpec; import java.util.*;
import javax.crypto.SecretKey; import javax.crypto.spec.SecretKeySpec;
import io.jsonwebtoken.Jwts;
import com.nimbusds.jose.JWSVerifier; import com.nimbusds.jose.crypto.*; import com.nimbusds.jwt.SignedJWT;

public class Audit {
  static PublicKey pub(Path dir, String name, String kf) throws Exception {
    String pem = Files.readString(dir.resolve(name + ".pub.pem")).replaceAll("-----[A-Z ]+-----", "").replaceAll("[^A-Za-z0-9+/=]", "");
    return KeyFactory.getInstance(kf).generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pem)));
  }
  interface V { void verify(String tok, String key) throws Exception; }
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    Map<String, PublicKey> pk = new HashMap<>();
    for (String k : new String[]{"rs2048", "rs3072", "rs4096"}) pk.put(k, pub(dir, k, "RSA"));
    pk.put("es256", pub(dir, "es256", "EC"));
    byte[] secret = Base64.getDecoder().decode(Files.readString(dir.resolve("hs256.secret.b64")).trim());
    SecretKey hs = new SecretKeySpec(secret, "HmacSHA256");
    List<String[]> rows = new ArrayList<>();
    for (String l : Files.readAllLines(dir.resolve("vectors.tsv"))) rows.add(l.split("\t"));
    V jjwt = (tok, key) -> { if (key.equals("hs256")) Jwts.parser().verifyWith(hs).build().parseSignedClaims(tok);
                             else Jwts.parser().verifyWith(pk.get(key)).build().parseSignedClaims(tok); };
    V nimbus = (tok, key) -> {
      SignedJWT j = SignedJWT.parse(tok);
      JWSVerifier v = key.equals("hs256") ? new MACVerifier(secret) : key.equals("es256") ? new ECDSAVerifier((ECPublicKey) pk.get(key)) : new RSASSAVerifier((RSAPublicKey) pk.get(key));
      if (!j.verify(v)) throw new SecurityException("bad signature"); };
    String[][] libs = {{"jjwt (io.jsonwebtoken)", Jwts.class.getPackage().getImplementationVersion()}, {"nimbus-jose-jwt", SignedJWT.class.getPackage().getImplementationVersion()}};
    V[] fns = {jjwt, nimbus};
    StringBuilder out = new StringBuilder("[");
    for (int i = 0; i < 2; i++) {
      Map<String, int[]> res = new LinkedHashMap<>();
      for (String[] r : rows) {
        int[] c = res.computeIfAbsent(r[2] + "/" + r[3], k -> new int[2]); c[1]++;
        try { fns[i].verify(r[4], r[2]); c[0]++; } catch (Throwable t) { }
      }
      out.append(i > 0 ? ",\n" : "\n").append(" {\"language\": \"Java\", \"runtime\": \"").append(System.getProperty("java.version")).append("\", \"library\": \"").append(libs[i][0]).append("\", \"version\": \"").append(libs[i][1]).append("\", \"results\": {");
      int n = 0; for (var e : res.entrySet()) out.append(n++ > 0 ? ", " : "").append("\"").append(e.getKey()).append("\": {\"accepted\": ").append(e.getValue()[0]).append(", \"total\": ").append(e.getValue()[1]).append("}");
      out.append("}}");
    }
    System.out.println(out.append("\n]"));
  }
}

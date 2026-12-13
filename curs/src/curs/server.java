package curs;

import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import java.awt.*;
import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;

public class server extends JFrame {
    private JTextArea logArea = new JTextArea();
    private KeyPair rsaKeyPair;

    public server() throws Exception {
        setTitle("Сервер приема файлов");
        setSize(400, 300);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        add(new JScrollPane(logArea), BorderLayout.CENTER);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        rsaKeyPair = kpg.generateKeyPair();

        new Thread(this::startServer).start();
    }

    private void startServer() {
        try (ServerSocket serverSocket = new ServerSocket(5000)) {
            log("Сервер запущен на порту 5000...");
            while (true) {
                try (Socket socket = serverSocket.accept();
                     DataInputStream in = new DataInputStream(socket.getInputStream());
                     DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {
                    log("Клиент подключился.");
                    byte[] pubKeyBytes = rsaKeyPair.getPublic().getEncoded();
                    out.writeInt(pubKeyBytes.length);
                    out.write(pubKeyBytes);
                    String fileName = in.readUTF();
                    String cipherAlg = in.readUTF();
                    String signAlg = in.readUTF();
                    String signKeyAlg = signAlg.contains("RSA") ? "RSA" : "DSA";
                    byte[] clientSignPubBytes = readBytes(in);
                    PublicKey clientSignPubKey = KeyFactory.getInstance(signKeyAlg)
                            .generatePublic(new X509EncodedKeySpec(clientSignPubBytes));
                    byte[] encSessionKey = readBytes(in);
                    byte[] encFileBytes = readBytes(in);
                    byte[] signatureBytes = readBytes(in);
                    Cipher rsaCipher = Cipher.getInstance("RSA");
                    rsaCipher.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate());
                    byte[] sessionKeyBytes = rsaCipher.doFinal(encSessionKey);
                    SecretKey sessionKey = new SecretKeySpec(sessionKeyBytes, cipherAlg);
                    Cipher fileCipher = Cipher.getInstance(cipherAlg);
                    fileCipher.init(Cipher.DECRYPT_MODE, sessionKey);
                    byte[] decryptedFile = fileCipher.doFinal(encFileBytes);
                    Signature sig = Signature.getInstance(signAlg);
                    sig.initVerify(clientSignPubKey);
                    sig.update(decryptedFile);
                    if (sig.verify(signatureBytes)) {
                    	File outDir = new File("src");
                        if (!outDir.exists()) {
                            outDir.mkdirs();
                        }
                        File outFile = new File(outDir, "received_" + fileName);
                        try (FileOutputStream fos = new FileOutputStream(outFile)) {
                            fos.write(decryptedFile);
                        }
                        log("Файл сохранен: " + outFile.getName() + " (Алгоритмы: " + cipherAlg + ", " + signAlg + ")");
                    } else {
                        log("Цифровая подпись недействительна");
                    }
                } catch (Exception e) {
                    log("Ошибка при обработке клиента: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            log("Ошибка сервера: " + e.getMessage());
        }
    }
    private byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        byte[] data = new byte[len];
        in.readFully(data);
        return data;
    }
    private void log(String msg) {
        SwingUtilities.invokeLater(() -> logArea.append(msg + "\n"));
    }
    public static void main(String[] args) throws Exception {
        new server().setVisible(true);
    }
}


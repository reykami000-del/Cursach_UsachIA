package curs;

import javax.crypto.*;
import javax.swing.*;
import java.awt.*;
import java.io.*;
import java.net.Socket;
import java.nio.file.Files;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;

public class client extends JFrame {
    private JComboBox<String> cipherBox = new JComboBox<>(new String[]{"AES", "DES"});
    private JComboBox<String> signBox = new JComboBox<>(new String[]{"SHA256withRSA", "SHA1withDSA"});
    private JLabel fileLabel = new JLabel("Файл не выбран");
    private File selectedFile;
    public client() {
        setTitle("Клиент отправки файлов");
        setSize(400, 200);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLayout(new GridLayout(4, 2, 5, 5));
        JButton chooseBtn = new JButton("Выбрать файл");
        JButton sendBtn = new JButton("Отправить");
        add(new JLabel("Алгоритм шифрования:"));
        add(cipherBox);
        add(new JLabel("Алгоритм подписи:"));
        add(signBox);
        add(chooseBtn);
        add(fileLabel);
        add(new JLabel(""));
        add(sendBtn);
        chooseBtn.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                selectedFile = chooser.getSelectedFile();
                fileLabel.setText(selectedFile.getName());
            }
        });
        sendBtn.addActionListener(e -> sendFile());
    }
    private void sendFile() {
        if (selectedFile == null) {
            JOptionPane.showMessageDialog(this, "Сначала выберите файл!");
            return;
        }
        String cipherAlg = (String) cipherBox.getSelectedItem();
        String signAlg = (String) signBox.getSelectedItem();
        String signKeyAlg = signAlg.contains("RSA") ? "RSA" : "DSA";

        try (Socket socket = new Socket("localhost", 5000);
             DataInputStream in = new DataInputStream(socket.getInputStream());
             DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {
            int srvKeyLen = in.readInt();
            byte[] srvKeyBytes = new byte[srvKeyLen];
            in.readFully(srvKeyBytes);
            PublicKey serverPubKey = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(srvKeyBytes));
            KeyPairGenerator signKpg = KeyPairGenerator.getInstance(signKeyAlg);
            signKpg.initialize(1024);
            KeyPair clientSignKeys = signKpg.generateKeyPair();
            byte[] fileBytes = Files.readAllBytes(selectedFile.toPath());
            Signature sig = Signature.getInstance(signAlg);
            sig.initSign(clientSignKeys.getPrivate());
            sig.update(fileBytes);
            byte[] signatureBytes = sig.sign();
            KeyGenerator kg = KeyGenerator.getInstance(cipherAlg);
            SecretKey sessionKey = kg.generateKey();

            Cipher fileCipher = Cipher.getInstance(cipherAlg);
            fileCipher.init(Cipher.ENCRYPT_MODE, sessionKey);
            byte[] encFileBytes = fileCipher.doFinal(fileBytes);
            Cipher rsaCipher = Cipher.getInstance("RSA");
            rsaCipher.init(Cipher.ENCRYPT_MODE, serverPubKey);
            byte[] encSessionKey = rsaCipher.doFinal(sessionKey.getEncoded());
            out.writeUTF(selectedFile.getName());
            out.writeUTF(cipherAlg);
            out.writeUTF(signAlg);
            writeBytes(out, clientSignKeys.getPublic().getEncoded());
            writeBytes(out, encSessionKey);
            writeBytes(out, encFileBytes);
            writeBytes(out, signatureBytes);
            JOptionPane.showMessageDialog(this, "Файл успешно отправлен!");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Ошибка: " + ex.getMessage());
        }
    }
    private void writeBytes(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new client().setVisible(true));
    }
}


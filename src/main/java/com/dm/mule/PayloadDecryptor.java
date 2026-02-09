package com.dm.mule;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

/* Developed By Pruthvi */
public class PayloadDecryptor {

	public static String decrypt(String encryptedPayload,String encryptionKey,String algorithm) {
		//encryptedPayload= "obPJm6+b1Ln4fY9cUDT58DT/MFVr+Sdphv8jhPPvStM\u003d";
		
		if (encryptedPayload == null || encryptionKey == null || algorithm == null) {
			throw new IllegalArgumentException("Encrypted payload, key and algorithm are required");
		}

		try {
			// Decode Base64 encrypted data
			byte[] encryptedBytes = Base64.getDecoder().decode(encryptedPayload);
			// Determine key size
			int keySize = "AES_128_CBC".equalsIgnoreCase(algorithm) ? 128 : 256;

			// Derive AES key using SHA-256
			byte[] key = deriveKey(encryptionKey, keySize);

			// Initialize cipher
			Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
			IvParameterSpec iv = new IvParameterSpec(new byte[16]); // Zero IV
			SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
			cipher.init(Cipher.DECRYPT_MODE, secretKey, iv);

			// Decrypt
			byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
			return new String(decryptedBytes);

		} catch (Exception e) {
			throw new RuntimeException("Decryption failed", e);
		}
	}

	/**
	 * Derive AES key from string using SHA-256
	 */
	private static byte[] deriveKey(String key, int keySize) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(key.getBytes());

		int length = keySize / 8;
		byte[] derivedKey = new byte[length];
		System.arraycopy(hash, 0, derivedKey, 0, length);
		return derivedKey;
	}

}
#[cfg(any(feature = "key-ecdsa", feature = "key-encryption"))]
use ssh_key::Algorithm;
#[cfg(feature = "key-encryption")]
use ssh_key::PrivateKey;

#[cfg(feature = "key-encryption")]
use crate::keys::pkcs8::{decode_pkcs8, encode_pkcs8_encrypted};

#[cfg(feature = "key-ecdsa")]
use super::decode_secret_key;

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_private_key() {
    let key = r#"-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDBNK0jwKqqf8zkM+Z2l++9r8bzdTS/XCoB4N1J07dPxpByyJyGbhvIy
1kLvY2gIvlmgBwYFK4EEACKhZANiAAQvPxAK2RhvH/k5inDa9oMxUZPvvb9fq8G3
9dKW1tS+ywhejnKeu/48HXAXgx2g6qMJjEPpcTy/DaYm12r3GTaRzOBQmxSItStk
lpQg5vf23Fc9fFrQ9AnQKrb1dgTkoxQ=
-----END EC PRIVATE KEY-----"#;
    decode_secret_key(key, None).unwrap();
}

#[cfg(feature = "key-encryption")]
#[test]
fn test_pkcs8_roundtrip() {
    let password = b"SomePassword";
    let original_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();

    let encrypted = encode_pkcs8_encrypted(password, 10, &original_key).unwrap();
    let decrypted = decode_pkcs8(&encrypted, Some(password)).unwrap();
    assert_eq!(decrypted, original_key);
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_private_key_with_full_domain_params() {
    // This key uses full EC domain parameters instead of a named curve OID.
    // Generated with: openssl ecparam -name prime256v1 -genkey -param_enc explicit -noout
    // The sec1 crate cannot parse this format; our fallback parser handles it.
    let key = "-----BEGIN EC PRIVATE KEY-----\n\
MIIBaAIBAQQguoBiuFhw88aF2jBBK9zZAxFL3fTXmSnjUt2usONDS+SggfowgfcC\n\
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////\n\
MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr\n\
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE\n\
axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W\n\
K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8\n\
YyVRAgEBoUQDQgAEqZqnpFc/+9yfQh7B/sx5dms/sccAtE+PoGTqAa4y399K1S0H\n\
b6KBhA+L9No0qBbsdpwaMewJChyf5AIft0Un3A==\n\
-----END EC PRIVATE KEY-----";
    let result = decode_secret_key(key, None);
    assert!(result.is_ok(), "Failed to parse EC key with full domain params: {:?}", result.err());
    let pk = result.unwrap();
    assert_eq!(pk.algorithm(), Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP256,
    });
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_p521_private_key_with_full_domain_params() {
    // P-521 key with full EC domain parameters (not named curve OID).
    // Generated with: openssl ecparam -name secp521r1 -genkey -param_enc explicit -noout
    let key = "-----BEGIN EC PRIVATE KEY-----\n\
MIICngIBAQRCAH2esSsV6PlGdsc5TekzHNtyj0vhHfok5t0UCXu08hL3ZYqe7JKP\n\
EjUiuV0NWoo++Zy3juTEB+nssQhOBd4DOBpmoIIBxzCCAcMCAQEwTQYHKoZIzj0B\n\
AQJCAf//////////////////////////////////////////////////////////\n\
////////////////////////////MIGfBEIB////////////////////////////\n\
//////////////////////////////////////////////////////////wEQgBR\n\
lT65YY4cmh+SmiGgtoVA7qLacluZsxXzuLSJkY7xCeFWGTlR7H6TexZSwL07sb8H\n\
NXPfiD0sNPHvRR/Ua1A/AAMVANCeiAApHLhTlsxnFzkyhKqg2mS6BIGFBADGhY4G\n\
twQE6c2ePstmI5W0QpxkgTkFP7Uh+CivYGtNPbqhS1537+dZKP4dwSei/6jeM0iz\n\
wYVqQpv5fn4xwuW9ZgEYOSlqeJo7wARcil+0LH0b2Zj1RElXm0RoF6+9Fyc+ZiyX\n\
7nKZXvQmQMVQuQE/rQdhNTxwhqJywkCIvpR2n9FmUAJCAf//////////////////\n\
////////////////////////+lGGh4O/L5Zrf8wBSPcJpdA7tcm4iZxHrrtvtx6R\n\
OGQJAgEBoYGJA4GGAAQAtGyQsquetaPetft29sZ1SxWcegQj59V3cSLSaQYpjesA\n\
ERfIfoSaPbVtCanBcJ4xIPvxaarrGhWCj1B3mjmSDv4B1DDMQiD6jggxZrzg+kRC\n\
vVH8f9/FHwjQjBWEtctiQzPShusqnD5I3hTBBbX/qh0XaLcLMz0bA0o/HHQ+0xUw\n\
Aak=\n\
-----END EC PRIVATE KEY-----";
    let result = decode_secret_key(key, None);
    assert!(result.is_ok(), "Failed to parse P-521 key with full domain params: {:?}", result.err());
    let pk = result.unwrap();
    assert_eq!(pk.algorithm(), Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP521,
    });
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_malformed_der_returns_error() {
    // Completely invalid data — not valid SEC1 or PKCS#8
    let result = decode_secret_key("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----", None);
    assert!(result.is_err(), "Should fail on malformed DER");

    // Truncated SEC1 key
    let result = decode_secret_key("-----BEGIN EC PRIVATE KEY-----\nMIIBaAIBAQQg\n-----END EC PRIVATE KEY-----", None);
    assert!(result.is_err(), "Should fail on truncated key");
}

/// A throwaway key made with `openssl genrsa -traditional -aes256 2048`.
#[cfg(feature = "rsa")]
pub(crate) fn rsa_key() -> PrivateKey {
    let key = r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,1E1072EB23C1C80E58805EC6601E69A4

FbPbdCmrSW16voxXMfqMYIza+QjaA6hassAfVAdWmHLd7bDJjQKbkDmnjqVl0+Ls
ZBtnUFRaeAT3E9ALRbPYzuN7AuWtTNLHYBH1LRNesa/ZGrCyd1GMHUVbKde6isEL
SI9mfX5ZXLNjQDXb/t2sC0tO5T2StKZ74UJ5gvPCD2GVaNtQkik93lAo2EZToX4+
FYpY4kFPTzPIsshfZgkVyUl06G7zfvXnoBakiO9PZOV0OTvkRMvcnwSRlX3KQqEl
O7fNQqupUyLLRDYogbeijsme3OS0bXF5ONlFqcVPNsfJlEKqhNsWH9672t+0OlyD
SAff1yWfrynM+6khbfkDOdN8qmZuCRmC4mgwwUyRu/LQkTUC2lH1BihTqTjnO6XE
3richCMja5Wu1B9z7PoakLcBF1ZNJT6DAjP1/Wy2Iv+40J/goF6vyYi4Yu+jfeVX
dG1n0LjOsKSWWah7pNBs0p+fo2kkfQ6Udvb63HqHW41+GyPAfaMNOP3/I8/XjJ4/
BYTpSwuqbW6svRrWFucdKjPK/qt6HfVaRgvj0qRqRhC4pnY+fkoUu0j7yldYjTu+
2iHE5ALQUtJpiXM9t34VGow8PGBEkuaegAL//PNIYxNwIHnwNKygL0DfPwqRWvQE
I5cSq7ojDPIm1+3/M9KyXcrZ9PqkAHchJkPlkVnP8S/EGNCfz+Fo2r6lzmXqLrYd
n5xzD3Yhk7VhSl/e0cKPvm8tsi3NnR35+5Bn0OaPUGflhTQHhmeI8ZjVymb5ZAG0
2Q9lfOTMxohRjuEHMdcPdSDZIo7cjE1lnqqkrQXqSiWIqfjQbWcVg6OaT2jl4Sdx
nItGEBNeEx+Rs966WUpRKb6XnyHFi+Y0ifF/pLXZiVn0+xSd2w5mJoBL+wjS4n+v
wLRCJrzLDbmli3DU9XKreptVhsbuxBrNRDwZ3ijzA1JsX/8oK35vd7KUXh4zuh8x
BnuTtlECG8khNHarprBtdOMBgT33Tmo5xBqxgNvaW9oFoAmR6QyECu43l9UBCsoj
3eArgjaWdnOne32VyMv35Fk0aWHFxlCvBNYoZaqdgudKGqYyv5a8uHvKf4K5JvCz
5M4QDKHQTnu/OSwyxYEKfT/+QuFCmz6zDJBrLpSe1nHXYlzndpjV0rxbtcYdzf7y
XBpGMJmKTU8hRrG3TcoEqB1rFP4WIU04V1nsWMckE6t+IGGvMMrA1sXfiIwzma87
5KQNaNIuXHW1sVGIPcG8JPP9sx0xGfMGGfTWQtv9hqlykNHH5Ze86MW1v7dhv52I
K9uK3JWFhK8QLNF4jOgVg5EVrQlSYhmGCBc192vHE4QYy/PsvWWCGhifS9hyaH9e
teg/oi12JWe5WUNw8x2wTfpAeVqCEKWyd87wagPGfExtr9EpNwS2sqtc+ncG1xQI
4Cx7zRD7dfdUITanE8Kq6aO0z+wo3jKivcdEVE/bwnVPZFtYBSWK5gC5P6GsXG6M
FWhZTsTKW79920znHhZ07Cuye+p0yagOB0zmKskmMqFawXQ6XAF1hilyMaiC0qx3
1Zvuy1wBvFD39WYanbdv+h9OKs9p3J8SIWy3FidxEhv9uySF54ZlqV2zAAbMkQN3
-----END RSA PRIVATE KEY-----"#;
    assert!(decode_secret_key(key, Some("wrong")).is_err());
    assert!(decode_secret_key(key, None).is_err());
    decode_secret_key(key, Some("storm-fixture")).unwrap()
}

#[cfg(feature = "rsa")]
#[test]
fn test_aes256_encrypted_pkcs1_key() {
    assert!(rsa_key().algorithm().is_rsa());
}

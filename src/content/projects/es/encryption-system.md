---
title: "Sistema de cifrado"
description: "Un sistema en Python para cifrar, firmar y verificar calificaciones académicas."
date: 2025-12-15
area: "Seguridad"
stack: ["Python", "Cryptography"]
tags: ["criptografía", "firma digital", "uni"]
repo: "https://github.com/kowyy/cripto_practica_25_26"
---


[Repositorio](https://github.com/kowyy/cripto_practica_25_26)

## Resumen

Este proyecto implementa un sistema de gestión de calificaciones académicas que protege las notas mediante cifrado y firmas digitales.

El sistema permite a los profesores asignar notas a los alumnos, con todo cifrado y firmado digitalmente. Los alumnos pueden después consultar sus notas y verificar que son válidas y que no han sido modificadas por un atacante externo.

### Desglose de módulos

- **user_manager.py**: Gestiona el registro de usuarios, la autenticación y la administración de credenciales
- **grade_system.py**: Gestiona las operaciones con notas
- **pki_manager.py**: Infraestructura de Clave Pública, generación y validación de certificados
- **crypto_manager.py**: Primitivas criptográficas (cifrado, firma, verificación)
- **audit_log.py**: Sistema de registro a prueba de manipulaciones
- **interactive_test.py**: Interfaz de línea de comandos para pruebas manuales

## El sistema PKI: la infraestructura de confianza

Una de las partes más importantes de este sistema es la Infraestructura de Clave Pública (PKI). Está modelada según el funcionamiento de las autoridades de certificación reales.

### Modelo de confianza jerárquico

El sistema usa una jerarquía de CA de dos niveles:

```python
# From pki_manager.py
def setup_pki():
    # Root CA
    root_key = generate_private_key()
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"ES"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"UC3M"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"UC3M Root CA"),
    ])

    root_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        root_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True,
    ).sign(root_key, hashes.SHA256())
```

**Root CA**: Es válida durante 10 años (3650 días) y existe únicamente para firmar la Sub CA. En un despliegue real, la generarías una sola vez, la usarías para firmar tus CA subordinadas y después guardarías la clave privada sin conexión (offline).

**Sub CA**: Esta CA intermedia es la que realmente emite los certificados de usuario. Es válida durante 5 años y tiene `path_length=0`, lo que significa que no puede crear más CA por debajo de ella, solo certificados de usuario final.

¿Por qué esta jerarquía? Seguridad mediante compartimentación. Si la clave de la Sub CA se ve comprometida, puedes revocarla con la Root CA y emitir una nueva. Pero si tu Root CA está offline y a salvo, toda tu PKI no se derrumba.

### Certificado de usuario

Cuando un usuario se registra, recibe un certificado firmado por la Sub CA:

```python
def issue_user_certificate(user_public_key, username, role):
    sub_key = load_key_encrypted(SUB_KEY_FILE)
    sub_cert = load_cert(SUB_CERT_FILE)

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"ES"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"UC3M"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"Rol: {role}"),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
    ])

    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        sub_cert.subject
    ).public_key(
        user_public_key
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True,
    ).sign(sub_key, hashes.SHA256())
```

Fíjate en cómo el rol va incrustado en el campo `ORGANIZATIONAL_UNIT_NAME`. Esto crea certificados basados en roles, donde la identidad incluye tanto quién eres como lo que se te permite hacer. Los certificados de usuario son válidos durante 1 año.

### Revocación de certificados

El sistema implementa una Lista de Revocación de Certificados (CRL):

```python
def revoke_certificate(cert_pem):
    cert = x509.load_pem_x509_certificate(cert_pem)
    serial = cert.serial_number

    crl = load_crl()

    revocation_entry = {
        'serial': serial,
        'revoked_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'reason': 'user_deletion'
    }

    crl.append(revocation_entry)
    save_crl(crl)
```

Cuando se elimina a un usuario, su certificado se añade a la CRL. Cada inicio de sesión consulta esta lista.

### Verificación de certificados

Una verificación de cadena completa que valida cada eslabón de la cadena de confianza:

```python
def verify_certificate(cert_pem):
    try:
        user_cert = x509.load_pem_x509_certificate(cert_pem)
        sub_cert = load_cert(SUB_CERT_FILE)
        root_cert = load_cert(ROOT_CERT_FILE)

        # Check revocation first
        revoked, revoked_at = is_revoked(user_cert)
        if revoked:
            raise Exception(f"Certificate revoked on {revoked_at}")

        # Verify User Cert is signed by Sub CA
        sub_cert.public_key().verify(
            user_cert.signature,
            user_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            user_cert.signature_hash_algorithm
        )

        # Verify Sub CA is signed by Root CA
        root_cert.public_key().verify(
            sub_cert.signature,
            sub_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            sub_cert.signature_hash_algorithm
        )

        # Verify Root CA is self-signed
        root_cert.public_key().verify(
            root_cert.signature,
            root_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            root_cert.signature_hash_algorithm
        )

        # Check validity dates for entire chain
        now = datetime.datetime.now(datetime.timezone.utc)

        for cert, name in [(user_cert, "User"), (sub_cert, "Sub CA"), (root_cert, "Root CA")]:
            if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
                raise Exception(f"{name} certificate expired or not yet valid")

        return True

    except Exception as e:
        print(f"Certificate verification failed: {e}")
        return False
```

Esto garantiza una validación de cadena correcta. Solo confías explícitamente en la Root CA, y toda la demás confianza se deriva mediante verificación criptográfica. Un atacante no puede inyectar certificados falsos en ningún nivel.

## Autenticación de usuarios: defensa en profundidad

La autenticación de usuarios combina varias capas de seguridad:

### Hash de contraseñas con salt

```python
# Registration
salt = os.urandom(16)
digest = hashes.Hash(hashes.SHA256())
digest.update(salt)
digest.update(password.encode())
password_hash = digest.finalize()

# Login verification
digest = hashes.Hash(hashes.SHA256())
digest.update(salt)
digest.update(password.encode())

if digest.finalize() != stored_hash:
    raise ValueError("Contraseña incorrecta.")
```

Cada usuario recibe un salt aleatorio único. Aunque dos usuarios tengan la misma contraseña, sus hashes serán completamente distintos. El salt se almacena en texto plano, pero se combina con la contraseña antes de calcular el hash.

### Derivación de claves

Se usa una Función de Derivación de Claves (KDF) adecuada para derivar una clave de cifrado robusta a partir de la contraseña.

```python
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# During registration
key_salt = os.urandom(16)  # Separate salt for key derivation
kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=key_salt,
    iterations=480000,
)
encryption_key = kdf.derive(password.encode())

# Encrypt with the derived key
private_key_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.BestAvailableEncryption(encryption_key)
)

# Store key_salt along with private_key_pem
db_users[username] = {
    'salt': salt,  # For password verification
    'hash': password_hash,
    'key_salt': key_salt,  # For key decryption
    'private_key_pem': private_key_pem,
    'role': role,
    'certificate_pem': certificate_pem
}

# During login
stored_key_salt = user_data['key_salt']
kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=stored_key_salt,
    iterations=480000,
)
encryption_key = kdf.derive(password.encode())

private_key = serialization.load_pem_private_key(
    user_data['private_key_pem'],
    password=encryption_key
)
```

La KDF aplica 480 000 iteraciones de SHA-256, lo que hace que los ataques de fuerza bruta sean computacionalmente costosos. Aunque alguien obtenga la base de datos, no podrá descifrar fácilmente las claves privadas.

Ten en cuenta que usamos **dos salts distintos**: uno para el hash de la contraseña (autenticación) y otro para la derivación de la clave (cifrado). Esto es defensa en profundidad.

Si alguien roba el archivo de la base de datos, no puede usar las claves privadas sin conocer las contraseñas, y la KDF hace que descifrar contraseñas sea extremadamente lento.

## Cifrado híbrido: el sistema de almacenamiento de notas

Las notas se protegen mediante **cifrado híbrido**, una combinación de criptografía simétrica y asimétrica.

### ¿Por qué híbrido?

RSA (cifrado asimétrico) es lento y solo puede cifrar cantidades pequeñas de datos. AES (cifrado simétrico) es rápido y admite cargas grandes, pero exige que ambas partes compartan la misma clave de forma segura. El cifrado híbrido nos da lo mejor de ambos mundos.

### Cifrado para varios destinatarios

Esta es la función de cifrado de notas:

```python
def encrypt_grade_entry(grade_data_str, student_cert_pem, prof_cert_pem):
    # Extract public keys
    student_pub_key = get_public_key_from_cert(student_cert_pem)
    prof_pub_key = get_public_key_from_cert(prof_cert_pem)

    # Generate ephemeral symmetric key (one-time use)
    sym_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(sym_key)
    nonce = os.urandom(12)

    # Encrypt the actual grade data with AES
    encrypted_grade = aesgcm.encrypt(nonce, grade_data_str.encode('utf-8'), None)

    # Wrap the AES key for the student
    enc_key_student = student_pub_key.encrypt(
        sym_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Wrap the same AES key for the professor
    enc_key_prof = prof_pub_key.encrypt(
        sym_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return encrypted_grade, enc_key_student, enc_key_prof, nonce
```

Esto es lo que ocurre:

1. **Se genera una clave AES-256 aleatoria** - Esta clave existe solo para esta entrada de nota (efímera)
2. **Se cifran los datos de la nota con AES-GCM** - Cifrado rápido y autenticado
3. **Se cifra la clave AES con la clave pública del alumno** - Ahora el alumno puede descifrarla
4. **Se cifra la misma clave AES con la clave pública del profesor** - Ahora el profesor también puede descifrarla

Los datos de la nota se cifran **una vez** con AES, pero la clave se cifra **dos veces** con distintas claves públicas. Ambos destinatarios pueden descifrar los datos de forma independiente, pero nadie más.

### AES-GCM: ¿por qué este modo?

El sistema usa AES en modo GCM (Galois/Counter Mode). Es un modo AEAD (Authenticated Encryption with Associated Data, cifrado autenticado con datos asociados), que proporciona:

- **Confidencialidad**: Los datos están cifrados
- **Integridad**: Se detecta cualquier manipulación
- **Autenticación**: Sabes que los datos no han sido modificados

Al descifrar:

```python
def decrypt_grade_hybrid(encrypted_grade, encrypted_sym_key, nonce, private_key):
    # Unwrap the AES key using RSA private key
    sym_key = private_key.decrypt(
        encrypted_sym_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Decrypt the grade using the recovered AES key
    aesgcm = AESGCM(sym_key)
    try:
        decrypted_data_bytes = aesgcm.decrypt(nonce, encrypted_grade, None)
        return decrypted_data_bytes.decode('utf-8')
    except InvalidTag:
        raise ValueError("Error de integridad: los datos parecen haber sido modificados")
```

Si alguien modifica la nota cifrada, se lanza la excepción `InvalidTag`. No puedes descifrarla y sabes de inmediato que algo va mal.

### Padding RSA-OAEP

Fíjate en el esquema de padding OAEP:

```python
padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
```

OAEP (Optimal Asymmetric Encryption Padding) es fundamental. El cifrado RSA en bruto es determinista y vulnerable a ciertos ataques. OAEP añade aleatorización y hace que el esquema de cifrado sea semánticamente seguro. Aunque cifres dos veces la misma clave AES, obtendrías textos cifrados distintos.

## Firmas digitales: no repudio

El cifrado protege la confidencialidad, pero ¿cómo garantizamos la autenticidad? Con firmas digitales.

### Firmas con marca de tiempo

El sistema usa firmas RSA-PSS con marcas de tiempo:

```python
def sign_data_with_timestamp(data_bytes, private_key):
    timestamp = get_timestamp()

    # Bind the timestamp to the data
    data_to_sign = data_bytes + timestamp.encode('utf-8')

    signature = private_key.sign(
        data_to_sign,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature, timestamp
```

La marca de tiempo se concatena con los datos de la nota antes de firmar. Esto previene los ataques de repetición (replay). No puedes tomar una firma antigua y hacerla pasar por nueva.

Cuando un profesor añade una nota:

```python
grade_data_str = f"Asignatura: {subject} | Calificación: {grade}"

signature, timestamp = crypto_manager.sign_data_with_timestamp(
    grade_data_str.encode('utf-8'),
    prof_session.private_key
)
```

### RSA-PSS: firmas probabilísticas

PSS (Probabilistic Signature Scheme) es a la firma lo que OAEP es al cifrado. Añade aleatorización para prevenir ataques de falsificación existencial. La firma incluye un salt aleatorio (distinto del salt de la contraseña), lo que hace que cada firma sea única incluso para mensajes idénticos.

### Verificación de firmas

Los alumnos verifican las firmas al consultar sus notas:

```python
def view_my_grades(student_session):
    for entry in db_grades[username]:
        (enc_grade, enc_key_student, _, nonce, signature, signer, timestamp) = entry

        # Decrypt the grade
        grade_str = crypto_manager.decrypt_grade_hybrid(
            enc_grade, enc_key_student, nonce, student_session.private_key
        )

        # Get the professor's public key from their certificate
        signer_cert = user_manager.get_user_certificate(signer)
        signer_pub = crypto_manager.get_public_key_from_cert(signer_cert)

        # Verify the signature
        is_valid = crypto_manager.verify_signature_with_timestamp(
            grade_str.encode('utf-8'), signature, timestamp, signer_pub
        )
```

Esto proporciona:

- **Autenticación**: Sabemos quién la firmó (el profesor)
- **Integridad**: Sabemos que la nota no ha sido alterada
- **No repudio**: El profesor no puede negar haber creado esta nota
- **Validación de la marca de tiempo**: Sabemos cuándo se creó y podemos detectar repeticiones

## Sistema de auditoría: detección de manipulaciones

El registro de auditoría no se limita a anotar eventos: detecta activamente las manipulaciones.

### Integridad basada en hashes

```python
def log_event(actor, action, target, status="SUCCESS"):
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

    entry = (f"[{timestamp}] "
             f"Actor: {actor:20} | "
             f"Action: {action:20} | "
             f"Target: {target} | "
             f"Status: {status}\n")

    # Verify nobody touched the file
    verify_audit_integrity()

    # Write the new entry
    with open(AUDIT_FILE, "a", encoding='utf-8') as f:
        f.write(entry)

    # Save the new hash
    save_audit_hash()
```

Cada vez que se registra un evento:

1. Se verifica que el hash actual del archivo coincide con el hash almacenado
2. Se añade la nueva entrada
3. Se calcula y se guarda el nuevo hash

El archivo de hash almacena:

```python
{
    'hash': 'sha256_hash_of_entire_log_file',
    'last_update': '2024-12-15T10:30:00+00:00'
}
```

Si alguien modifica directamente el archivo de registro (abriéndolo en un editor de texto y cambiando una línea), la siguiente operación lo detectará:

```python
def verify_audit_integrity():
    with open(AUDIT_HASH_FILE, 'r') as f:
        stored_data = json.load(f)
        stored_hash = stored_data.get('hash')

    current_hash = compute_file_hash(AUDIT_FILE)

    if current_hash != stored_hash:
        print("\nALERTA DE SEGURIDAD")
        print("El archivo de auditoría ha sido modificado externamente.")
        print(f"Hash esperado: {stored_hash}")
        print(f"Hash actual:   {current_hash}")
        return False
```

### Traza de auditoría completa

Cada acción significativa queda registrada:

```python
# User registration
audit_log.log_event("System", "REGISTER_USER", username, "SUCCESS")

# Login attempts (success and failure)
audit_log.log_event(username, "LOGIN", "System", "FAIL_BAD_PASS")
audit_log.log_event(username, "LOGIN", "System", "SUCCESS")

# Grade operations with full details
change_detail = f"{student_username} | ANTES: [{old_grade_str}] → AHORA: [{new_grade_str}]"
audit_log.log_event(prof_session.username, "MODIFY_GRADE", change_detail, "SUCCESS")
```

Esto crea una línea temporal forense. Si algo sale mal, puedes rastrear exactamente qué pasó y quién lo hizo.

## Persistencia de datos: escrituras atómicas

Todas las operaciones sobre la base de datos usan escrituras atómicas para evitar la corrupción:

```python
def save_grades_db():
    temp_file = DB_GRADES_FILE + ".tmp"

    # ... prepare data ...

    try:
        with open(temp_file, 'w') as f:
            json.dump(data_to_save, f, indent=4)

        # Atomic rename - either succeeds completely or not at all
        os.replace(temp_file, DB_GRADES_FILE)

    except IOError as e:
        print(f"Error al guardar notas: {e}")
        if os.path.exists(temp_file):
            os.remove(temp_file)
```

El patrón de escribir en un archivo temporal y después renombrar garantiza que nunca haya una base de datos escrita a medias. Si el proceso falla durante la escritura, el archivo original permanece intacto. `os.replace()` es atómico en todas las plataformas principales.

## Ejemplo del ciclo de vida de una nota

Veamos el ciclo de vida completo de una nota para unir todas las piezas:

### 1. El profesor añade una nota

```python
grade_system.add_grade(prof_session, "Adam", "Cryptography", "9.5")
```

Internamente:
- Valida el rol de profesor
- Valida que el alumno existe y tiene un certificado válido
- Crea la cadena de la nota: `"Asignatura: Cryptography | Calificación: 9.5"`
- Firma los datos con la clave privada del profesor + marca de tiempo
- Genera una clave AES-256 aleatoria
- Cifra la nota con AES-GCM
- Cifra la clave AES con la clave pública del alumno (obtenida del certificado)
- Cifra la clave AES con la clave pública del profesor
- Almacena: `(encrypted_grade, enc_key_student, enc_key_prof, nonce, signature, prof_username, timestamp)`
- Guarda en la base de datos de forma atómica
- Registra el evento en el sistema de auditoría

### 2. El alumno consulta la nota

```python
grade_system.view_my_grades(student_session)
```

Internamente:
- Recupera todas las entradas de notas de este alumno
- Para cada nota:
  - Descifra la clave AES con la clave privada del alumno (RSA-OAEP)
  - Descifra los datos de la nota con la clave AES recuperada (AES-GCM)
  - Recupera el certificado del profesor
  - Extrae la clave pública del profesor del certificado
  - Verifica la firma con la clave pública del profesor (RSA-PSS)
  - Valida que la marca de tiempo no sea demasiado antigua ni futura
  - Muestra: datos de la nota, nombre del profesor, marca de tiempo, estado de la verificación
- Registra el evento de consulta

### 3. El profesor modifica la nota

```python
grade_system.modify_grade(prof_session, "Adam", 0, "Asignatura: Cryptography | Calificación: 10.0")
```

Internamente:
- Valida que el profesor es el autor de esta nota
- Descifra la nota antigua para el registro de auditoría
- Crea una nueva firma con la marca de tiempo actual
- Vuelve a cifrar con una clave AES nueva
- Sustituye la entrada de la base de datos
- Registra: `"MODIFY_GRADE | Adam | ANTES: [9.5] → AHORA: [10.0]"`

La firma antigua deja de ser válida para los datos nuevos. No se pueden modificar notas sin dejar rastro.

## Ejecución

Para ejecutar el programa, solo tienes que clonarlo y después:

```bash
python ./interactive_test.py
# or
python ./main.py
```

Así podrás visualizar cómo se almacena todo y cómo funciona.

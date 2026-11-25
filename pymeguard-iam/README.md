# 🛡️ PymeGuard IAM — Gestor Ligero de Identidades y Accesos para PyMEs

**PymeGuard IAM** es una solución empresarial ligera de Gestión de Identidad y Accesos (IAM) y Single Sign-On (SSO) diseñada específicamente para pequeñas y medianas empresas. Proporciona autenticación robusta, control de acceso basado en roles (RBAC), segundo factor de autenticación (2FA TOTP), revocación de sesiones en tiempo real (*One-Click Offboarding*) y auditoría forense inmutable.

---

## 🏗️ Arquitectura del Sistema

```
pymeguard-iam/
├── backend/
│   ├── main.py          # API REST con FastAPI, SQLite, JWT (HS256) y TOTP
│   └── iam_pyme.db      # Base de datos relacional SQLite (auto-generada)
├── frontend/
│   └── index.html       # Interfaz responsiva moderna con Tailwind CSS y Vanilla JS
├── requirements.txt     # Dependencias Python (FastAPI, PyJWT, PyOTP, Bcrypt, Passlib)
└── README.md            # Documentación técnica y manual de despliegue
```

### Características Técnicas y de Ciberseguridad

1. **Autenticación y Sesiones Criptográficas**:
   - Firmado de tokens **JWT (HS256)** con expiración configurable (60 minutos por defecto).
   - Control de sesiones mediante `token_version` en base de datos. Cualquier cambio de contraseña u offboarding invalida tokens activos de inmediato.
2. **Defensa Anti-Fuerza Bruta**:
   - Bloqueo preventivo de cuentas tras alcanzar el umbral de intentos fallidos configurado en las políticas institucionales.
3. **Segundo Factor de Autenticación (2FA TOTP)**:
   - Generación de claves seguras Base32 y URI de aprovisionamiento estándar compatible con Google Authenticator, Microsoft Authenticator o Authy.
4. **Catálogo y Simulación de Single Sign-On (SSO)**:
   - Emisión de tokens efímeros firmados por aplicación (5 min de vigencia) para integración directa con sistemas de la empresa (ERP, Nube, Infraestructura).
5. **Auditoría Forense Inmutable**:
   - Registro cronológico detallado de todos los eventos (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `EMERGENCY_OFFBOARDING`, `2FA_ENABLED`, etc.) con IP de origen y actor.

---

## 🚀 Guía de Instalación y Ejecución

### Prerrequisitos
- **Python 3.10+** (probado en Python 3.12)
- Navegador web moderno (Chrome, Edge, Firefox, Safari)

### 1. Clonar o acceder al directorio del proyecto
```powershell
cd pymeguard-iam
```

### 2. Instalar dependencias
```powershell
pip install -r requirements.txt
```

### 3. Iniciar el servidor IAM
```powershell
python backend/main.py
```
El servidor se iniciará en `http://127.0.0.1:8000`.

### 4. Abrir la Aplicación
Abre tu navegador e ingresa a:
👉 **[http://127.0.0.1:8000](http://127.0.0.1:8000)**

---

## 🔑 Credenciales Predeterminadas y Matriz de Acceso

El sistema realiza un **seed automático** al inicializar la base de datos con las siguientes cuentas operativas:

| Usuario | Contraseña Inicial | Rol | Alcance de Permisos |
| :--- | :--- | :--- | :--- |
| **`admin`** | `Admin123*` | **ADMIN** | Acceso total: Gestión de usuarios, One-Click Offboarding, catálogo SSO, políticas y bitácora. |
| **`empleado`** | `User123*` | **CONTADOR** | Portal del empleado, aplicaciones contables y nube, autogestión de 2FA y cambio de contraseña. |

### Matriz de Aplicaciones SSO Sembradas

| Aplicación Corporativa | URL de Servicio | Roles Autorizados |
| :--- | :--- | :--- |
| **Sistema Contable ERP** | `https://ejemplo-erp.local/sso` | `ADMIN`, `CONTADOR` |
| **Nube Corporativa** | `https://ejemplo-cloud.local/sso` | `ADMIN`, `CONTADOR`, `EMPLEADO` |
| **Panel de Infraestructura** | `https://ejemplo-infra.local/sso` | `ADMIN` |

---

## 🧪 Flujo de Pruebas Recomendado

### 1. Verificación de Estado y Healthcheck
Realiza una petición GET a la API:
```powershell
curl http://127.0.0.1:8000/api/health
```
*Respuesta esperada:* `{"status": "ok", "system": "PymeGuard IAM"}`

### 2. Inicio de Sesión de Administrador
1. Entra a `http://127.0.0.1:8000`.
2. Haz clic en el botón de acceso rápido **"Admin"** (o escribe `admin` / `Admin123*`).
3. Comprueba el ingreso al panel administrativo con métricas en tiempo real.

### 3. Activación de 2FA TOTP (Autenticación en Dos Pasos)
1. En la esquina superior derecha, haz clic en **"Activar 2FA"**.
2. Escanea el código QR con tu app de autenticación o usa el código secreto mostrado.
3. Cierra sesión e ingresa nuevamente; el sistema solicitará el código de 6 dígitos para conceder acceso.

### 4. Alta de Empleado y Gestión RBAC
1. Dirígete a la pestaña **"Usuarios"**.
2. Completa el formulario para registrar un nuevo empleado con rol `EMPLEADO`.
3. Observa cómo aparece inmediatamente en la tabla con sus accesos activos.

### 5. Prueba de One-Click Offboarding (Revocación Inmediata)
1. En la lista de usuarios, haz clic en el botón rojo **"Revocar"** correspondiente al usuario.
2. Confirma la acción en el modal.
3. El usuario cambiará a estado `Revocado` y su `token_version` se incrementará, impidiendo cualquier llamada posterior con sus tokens anteriores.

### 6. Simulación de Single Sign-On (SSO)
1. En el portal principal o en la pestaña **"Mis Accesos"**, haz clic en **"Abrir servicio"** sobre cualquier aplicación autorizada.
2. El sistema generará y mostrará el enlace seguro con token efímero SSO JWT firmado para acceder sin volver a digitar credenciales.

### 7. Exportación de Bitácora Forense
1. Ve a la pestaña **"Bitácora"**.
2. Revisa el historial cronológico de auditoría con actor, acción, detalle y fecha.
3. Haz clic en **"Exportar CSV"** para descargar el informe listo para auditorías externas.

---

## 🔒 Variables de Entorno Opcionales

Puedes configurar las siguientes variables de entorno antes de ejecutar el servidor:

| Variable | Valor por Defecto | Descripción |
| :--- | :--- | :--- |
| `JWT_SECRET` | *(Clave interna segura)* | Clave simétrica para firmar y verificar tokens JWT. |
| `PORT` | `8000` | Puerto de escucha HTTP del servidor FastAPI. |

---

## 📄 Licencia y Uso Académico / Profesional
Desarrollado como prototipo funcional de alta seguridad para la gestión de identidades y accesos en Pymes.

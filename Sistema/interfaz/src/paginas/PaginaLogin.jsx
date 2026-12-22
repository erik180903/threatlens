import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useSesion } from "../sesion/ProveedorSesion";
import "./PaginaLogin.css";

export function PaginaLogin() {
  const sesion = useSesion();
  const navegar = useNavigate();

  const estadoUsuario = useState("");
  const usuario = estadoUsuario[0];
  const ponUsuario = estadoUsuario[1];

  const estadoClave = useState("");
  const clave = estadoClave[0];
  const ponClave = estadoClave[1];

  const estadoError = useState("");
  const error = estadoError[0];
  const ponError = estadoError[1];


  async function alEnviar(evento) {
    evento.preventDefault();
    ponError("");

    if (usuario.trim() === "" || clave.trim() === "") {
      ponError("Escribe usuario y contraseña.");
      return;
    }

    try {
      const respuesta = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ usuario: usuario.trim(), clave: clave }),
      });

      if (!respuesta.ok) {
        ponError("Usuario o contraseña incorrectos.");
        return;
      }

      const datos = await respuesta.json();
      sesion.iniciar({ nombre: datos.nombre, rol: datos.rol, token: datos.token });
      navegar("/alertas", { replace: true });
    } catch (e) {
      ponError("No se pudo conectar con el servidor. Intenta de nuevo.");
    }
  }

  return (
    <div className="login">
      <form className="login__tarjeta" onSubmit={alEnviar}>
        <div className="login__marca">ThreatLens</div>
        <p className="login__subtitulo">Acceso al panel de monitoreo</p>

        <label className="login__campo">
          <span>Contraseña</span>
          <input
            type="password"
            value={clave}
            onChange={function (e) {
              ponClave(e.target.value);
            }}
          />
        </label>

        <label className="login__campo">
          <span>Rol</span>
          <select
            value={rol}
            onChange={function (e) {
              ponRol(e.target.value);
            }}
          >
            <option value="administrador">Administrador</option>
            <option value="personal">Personal</option>
          </select>
        </label>

        {error ? <p className="login__error">{error}</p> : null}

        <button type="submit" className="login__boton">
          Entrar
        </button>

        <p className="login__nota">
          Ingresa con las credenciales que te asignaron.
        </p>
      </form>
    </div>
  );
}
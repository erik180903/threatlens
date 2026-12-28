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

  const estadoVerClave = useState(false);
  const verClave = estadoVerClave[0];
  const ponVerClave = estadoVerClave[1];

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
      navegar("/dashboard", { replace: true });
    } catch (e) {
      ponError("No se pudo conectar con el servidor. Intenta de nuevo.");
    }
  }

  return (
    <div className="login">
      <form className="login__tarjeta" onSubmit={alEnviar}>
        <div className="login__logo">
          <svg className="login__escudo" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 3 20 6v5c0 4.5-3.1 7.8-8 9-4.9-1.2-8-4.5-8-9V6Z" />
            <path d="M9 12l2 2 4-4" />
          </svg>
          <span className="login__marca">ThreatLens</span>
        </div>
        <p className="login__lema">Sistema de detección para PYMES</p>

        <h1 className="login__titulo">Iniciar sesión</h1>
        <p className="login__subtitulo">Accede con tus credenciales corporativas</p>

        <div className="login__aviso">Acceso restringido a personal autorizado</div>

        <label className="login__campo">
          <span>Usuario</span>
          <input
            type="text"
            value={usuario}
            onChange={function (e) {
              ponUsuario(e.target.value);
            }}
            autoFocus
          />
        </label>

        <label className="login__campo">
          <span>Contraseña</span>
          <span className="login__clave">
            <input
              type={verClave ? "text" : "password"}
              value={clave}
              onChange={function (e) {
                ponClave(e.target.value);
              }}
            />
            <button
              type="button"
              className="login__ojo"
              onClick={function () {
                ponVerClave(!verClave);
              }}
              aria-label={verClave ? "Ocultar contraseña" : "Mostrar contraseña"}
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
                <circle cx="12" cy="12" r="3" />
                {verClave ? <path d="M4 4l16 16" /> : null}
              </svg>
            </button>
          </span>
        </label>

        {error ? <p className="login__error">{error}</p> : null}

        <button type="submit" className="login__boton">
          Entrar
        </button>

        <div className="login__protegido">
          <span className="login__linea"></span>
          <span className="login__protegido-txt">protegido por</span>
          <span className="login__linea"></span>
        </div>
        <div className="login__chips">
          <span className="login__chip">● Microsoft Defender</span>
          <span className="login__chip">● ML activo</span>
        </div>
      </form>
    </div>
  );
}
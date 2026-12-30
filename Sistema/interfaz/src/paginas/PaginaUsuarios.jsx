import { useEffect, useState } from "react";
import { Modal } from "../componentes/Modal";
import { useAlertas } from "../datos/useAlertas";
import "./PaginaUsuarios.css";

// Arma los encabezados con el token de la sesion (para las llamadas protegidas).
function cabeceras() {
  const crudo = localStorage.getItem("tl_sesion");
  const sesion = crudo ? JSON.parse(crudo) : null;
  const token = sesion ? sesion.token : "";
  return { "Content-Type": "application/json", Authorization: "Bearer " + token };
}

// Dos iniciales a partir de un nombre o host, para el avatar.
function iniciales(texto) {
  const limpio = (texto || "").trim();
  if (limpio === "") {
    return "?";
  }
  const partes = limpio.split(/\s+/);
  if (partes.length === 1) {
    return partes[0].slice(0, 2).toUpperCase();
  }
  return (partes[0][0] + partes[1][0]).toUpperCase();
}

function Avatar(props) {
  return <span className="admin__avatar">{iniciales(props.texto)}</span>;
}

// Etiqueta de estado (Activo / Inactivo) con su color.
function Estado(props) {
  const valor = props.valor;
  const clase = valor === "Activo" ? "estado estado--activo" : "estado estado--inactivo";
  return <span className={clase}>{valor}</span>;
}

// Formulario de alta de equipo (dentro del modal).
function FormularioEquipo(props) {
  const alGuardar = props.alGuardar;

  const estadoHost = useState("");
  const host = estadoHost[0];
  const ponHost = estadoHost[1];

  const estadoIp = useState("");
  const ip = estadoIp[0];
  const ponIp = estadoIp[1];

  const estadoArea = useState("");
  const area = estadoArea[0];
  const ponArea = estadoArea[1];

  const estadoAsignado = useState("");
  const asignado = estadoAsignado[0];
  const ponAsignado = estadoAsignado[1];

  function alEnviar(evento) {
    evento.preventDefault();
    if (host.trim() === "" || ip.trim() === "") {
      return;
    }
    alGuardar({
      host: host.trim(),
      ip: ip.trim(),
      sistema: "Por detectar",
      area: area.trim(),
      usuario: asignado,
    });
  }

  return (
    <form className="formulario" onSubmit={alEnviar}>
      <h3 className="formulario__titulo">Alta de equipo</h3>
      <label className="formulario__campo">
        <span>Nombre de host</span>
        <input type="text" value={host} onChange={function (e) { ponHost(e.target.value); }} autoFocus />
      </label>
      <label className="formulario__campo">
        <span>Dirección IP</span>
        <input type="text" value={ip} onChange={function (e) { ponIp(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Área</span>
        <input type="text" value={area} placeholder="Ej. Ventas, Contabilidad" onChange={function (e) { ponArea(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Usuario asignado</span>
        <select value={asignado} onChange={function (e) { ponAsignado(e.target.value); }}>
          <option value="">— sin asignar —</option>
          {props.usuarios.map(function (u) {
            return <option key={u.usuario} value={u.usuario}>{u.usuario} ({u.rol})</option>;
          })}
        </select>
      </label>
      <button type="submit" className="formulario__boton">Dar de alta</button>
    </form>
  );
}

// Formulario de alta de usuario (dentro del modal).
function FormularioUsuario(props) {
  const alGuardar = props.alGuardar;

  const estadoUsuario = useState("");
  const usuario = estadoUsuario[0];
  const ponUsuario = estadoUsuario[1];

  const estadoClave = useState("");
  const clave = estadoClave[0];
  const ponClave = estadoClave[1];

  const estadoNombre = useState("");
  const nombre = estadoNombre[0];
  const ponNombre = estadoNombre[1];

  const estadoCorreo = useState("");
  const correo = estadoCorreo[0];
  const ponCorreo = estadoCorreo[1];

  const estadoRol = useState("personal");
  const rol = estadoRol[0];
  const ponRol = estadoRol[1];

  function alEnviar(evento) {
    evento.preventDefault();
    if (usuario.trim() === "" || clave.trim() === "" || nombre.trim() === "") {
      return;
    }
    alGuardar({
      usuario: usuario.trim(),
      contrasena: clave,
      nombre: nombre.trim(),
      correo: correo.trim(),
      rol: rol,
    });
  }

  return (
    <form className="formulario" onSubmit={alEnviar}>
      <h3 className="formulario__titulo">Alta de usuario</h3>
      <label className="formulario__campo">
        <span>Usuario (para iniciar sesión)</span>
        <input type="text" value={usuario} onChange={function (e) { ponUsuario(e.target.value); }} autoFocus />
      </label>
      <label className="formulario__campo">
        <span>Contraseña</span>
        <input type="password" value={clave} onChange={function (e) { ponClave(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Nombre</span>
        <input type="text" value={nombre} onChange={function (e) { ponNombre(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Correo</span>
        <input type="email" value={correo} onChange={function (e) { ponCorreo(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Rol</span>
        <select value={rol} onChange={function (e) { ponRol(e.target.value); }}>
          <option value="personal">Personal</option>
          <option value="administrador">Administrador</option>
        </select>
      </label>
      <button type="submit" className="formulario__boton">Crear usuario</button>
    </form>
  );
}

// Formulario para editar un usuario existente (nombre, correo, rol).
function FormularioEditarUsuario(props) {
  const original = props.usuario;
  const alGuardar = props.alGuardar;

  const estadoNombre = useState(original.nombre || "");
  const nombre = estadoNombre[0];
  const ponNombre = estadoNombre[1];

  const estadoCorreo = useState(original.correo || "");
  const correo = estadoCorreo[0];
  const ponCorreo = estadoCorreo[1];

  const estadoRol = useState(original.rol || "personal");
  const rol = estadoRol[0];
  const ponRol = estadoRol[1];

  function alEnviar(evento) {
    evento.preventDefault();
    alGuardar({
      usuario: original.usuario,
      nombre: nombre.trim(),
      correo: correo.trim(),
      rol: rol,
    });
  }

  return (
    <form className="formulario" onSubmit={alEnviar}>
      <h3 className="formulario__titulo">Editar usuario</h3>
      <p className="formulario__nota">Usuario: {original.usuario}</p>
      <label className="formulario__campo">
        <span>Nombre</span>
        <input type="text" value={nombre} onChange={function (e) { ponNombre(e.target.value); }} autoFocus />
      </label>
      <label className="formulario__campo">
        <span>Correo</span>
        <input type="email" value={correo} onChange={function (e) { ponCorreo(e.target.value); }} />
      </label>
      <label className="formulario__campo">
        <span>Rol</span>
        <select value={rol} onChange={function (e) { ponRol(e.target.value); }}>
          <option value="personal">Personal</option>
          <option value="administrador">Administrador</option>
        </select>
      </label>
      <button type="submit" className="formulario__boton">Guardar cambios</button>
    </form>
  );
}

export function PaginaUsuarios() {
  const datosAlertas = useAlertas();
  const alertas = datosAlertas.alertas;

  const estadoEquipos = useState([]);
  const equipos = estadoEquipos[0];
  const ponEquipos = estadoEquipos[1];

  const estadoUsuarios = useState([]);
  const usuarios = estadoUsuarios[0];
  const ponUsuarios = estadoUsuarios[1];

  const estadoModalEquipo = useState(false);
  const modalEquipo = estadoModalEquipo[0];
  const ponModalEquipo = estadoModalEquipo[1];

  const estadoModalUsuario = useState(false);
  const modalUsuario = estadoModalUsuario[0];
  const ponModalUsuario = estadoModalUsuario[1];

  // Usuario que se esta editando (null = no hay edicion abierta).
  const estadoEditando = useState(null);
  const editando = estadoEditando[0];
  const ponEditando = estadoEditando[1];

  // Conteo de alertas por equipo (por su host).
  const conteos = {};
  alertas.forEach(function (a) {
    const h = a.equipo;
    if (conteos[h] === undefined) {
      conteos[h] = 0;
    }
    conteos[h] = conteos[h] + 1;
  });

  async function agregarEquipo(datos) {
    await fetch("/api/equipos", { method: "POST", headers: cabeceras(), body: JSON.stringify(datos) });
    ponModalEquipo(false);
    cargarEquipos();
  }

  async function darDeBajaEquipo(host) {
    await fetch("/api/equipos?host=" + encodeURIComponent(host), { method: "DELETE", headers: cabeceras() });
    cargarEquipos();
  }

  async function agregarUsuario(datos) {
    await fetch("/api/usuarios", { method: "POST", headers: cabeceras(), body: JSON.stringify(datos) });
    ponModalUsuario(false);
    cargarUsuarios();
  }

  async function editarUsuario(datos) {
    await fetch("/api/usuarios", { method: "PUT", headers: cabeceras(), body: JSON.stringify(datos) });
    ponEditando(null);
    cargarUsuarios();
  }

  async function eliminarUsuario(usuario) {
    await fetch("/api/usuarios?usuario=" + encodeURIComponent(usuario), { method: "DELETE", headers: cabeceras() });
    cargarUsuarios();
  }

  async function cargarEquipos() {
    const r = await fetch("/api/equipos", { headers: cabeceras() });
    if (r.ok) {
      const lista = await r.json();
      ponEquipos(lista);
    }
  }

  async function cargarUsuarios() {
    const r = await fetch("/api/usuarios", { headers: cabeceras() });
    if (r.ok) {
      const lista = await r.json();
      ponUsuarios(lista);
    }
  }

  useEffect(function () {
    cargarEquipos();
    cargarUsuarios();
  }, []);

  return (
    <div className="admin">
      <h2 className="pagina__titulo">Usuarios y equipos</h2>
      <p className="pagina__nota">
        Inventario tecnológico y humano: alta y baja de equipos monitoreados y
        administración de cuentas de usuario.
      </p>

      <section className="admin__seccion">
        <div className="admin__cabecera">
          <h3 className="admin__titulo">Equipos monitoreados</h3>
          <button className="admin__agregar" onClick={function () { ponModalEquipo(true); }}>
            + Agregar equipo
          </button>
        </div>
        <div className="admin__marco">
          <table className="admin__tabla">
            <thead>
              <tr>
                <th>Nombre de host</th>
                <th>Dirección IP</th>
                <th>Área</th>
                <th>Usuario asignado</th>
                <th>Alertas</th>
                <th>Estado</th>
                <th aria-label="Acciones"></th>
              </tr>
            </thead>
            <tbody>
              {equipos.map(function (eq) {
                const num = conteos[eq.host] || 0;
                return (
                  <tr key={eq.host}>
                    <td>
                      <span className="admin__celda-icono">
                        <Avatar texto={eq.host} />
                        <span className="admin__mono">{eq.host}</span>
                      </span>
                    </td>
                    <td className="admin__mono">{eq.ip}</td>
                    <td>{eq.area || "—"}</td>
                    <td>{eq.usuario || "—"}</td>
                    <td>
                      <span className={num > 0 ? "admin__alertas admin__alertas--hay" : "admin__alertas"}>
                        {num}
                      </span>
                    </td>
                    <td><Estado valor={eq.estado} /></td>
                    <td className="admin__acciones">
                      <button className="admin__baja" onClick={function () { darDeBajaEquipo(eq.host); }}>
                        Baja
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="admin__seccion">
        <div className="admin__cabecera">
          <h3 className="admin__titulo">Cuentas de usuario</h3>
          <button className="admin__agregar" onClick={function () { ponModalUsuario(true); }}>
            + Agregar usuario
          </button>
        </div>
        <div className="admin__marco">
          <table className="admin__tabla">
            <thead>
              <tr>
                <th>Nombre</th>
                <th>Correo</th>
                <th>Rol</th>
                <th>Estado</th>
                <th aria-label="Acciones"></th>
              </tr>
            </thead>
            <tbody>
              {usuarios.map(function (us) {
                return (
                  <tr key={us.usuario}>
                    <td>
                      <span className="admin__celda-icono">
                        <Avatar texto={us.nombre || us.usuario} />
                        <span>{us.nombre || us.usuario}</span>
                      </span>
                    </td>
                    <td className="admin__mono">{us.correo || "—"}</td>
                    <td className="admin__rol">{us.rol}</td>
                    <td><Estado valor={us.estado || "Activo"} /></td>
                    <td className="admin__acciones">
                      <button className="admin__editar" onClick={function () { ponEditando(us); }}>
                        Editar
                      </button>
                      <button className="admin__baja" onClick={function () { eliminarUsuario(us.usuario); }}>
                        Eliminar
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {modalEquipo ? (
        <Modal alCerrar={function () { ponModalEquipo(false); }}>
          <FormularioEquipo alGuardar={agregarEquipo} usuarios={usuarios} />
        </Modal>
      ) : null}

      {modalUsuario ? (
        <Modal alCerrar={function () { ponModalUsuario(false); }}>
          <FormularioUsuario alGuardar={agregarUsuario} />
        </Modal>
      ) : null}

      {editando ? (
        <Modal alCerrar={function () { ponEditando(null); }}>
          <FormularioEditarUsuario usuario={editando} alGuardar={editarUsuario} />
        </Modal>
      ) : null}
    </div>
  );
}
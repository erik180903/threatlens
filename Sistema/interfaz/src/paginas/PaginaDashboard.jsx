import { Link } from "react-router-dom";
import { useAlertas } from "../datos/useAlertas";
import { useSesion } from "../sesion/ProveedorSesion";
import { formatearFecha } from "../utiles/fecha";
import "./PaginaDashboard.css";
import { GraficasAlertas } from "../componentes/GraficasAlertas";
import { GraficaDona } from "../componentes/GraficaDona";
import { useEquipos } from "../datos/useEquipos";
import { TarjetasEquipos } from "../componentes/TarjetasEquipos";
import { useConfig } from "../datos/useConfig";
import { PanelEstado } from "../componentes/PanelEstado";

const VECTOR_TEXTO = {
  phishing: "Phishing",
  acceso_remoto: "Acceso remoto",
  malware: "Archivo malicioso",
};

const NIVEL_TEXTO = {
  alto: "Alto riesgo",
  medio: "Riesgo medio",
  bajo: "Riesgo bajo",
};

export function PaginaDashboard() {
  const datos = useAlertas();
  const alertas = datos.alertas;
  const cargando = datos.cargando;
  const error = datos.error;
  const datosEquipos = useEquipos();
  const equipos = datosEquipos.equipos;
  const datosConfig = useConfig();
  const intervalo = datosConfig.intervalo;
  const guardarIntervalo = datosConfig.guardar;

  const sesion = useSesion();
  const usuario = sesion.usuario;
  const esAdmin = usuario && usuario.rol === "administrador";

  if (cargando) {
    return <p className="app__estado">Cargando panel…</p>;
  }
  if (error) {
    return <p className="app__estado app__estado--error">Error: {error}</p>;
  }

  // Conteos por vector.
  let phishing = 0;
  let accesos = 0;
  let malware = 0;
  alertas.forEach(function (a) {
    if (a.tipo_amenaza === "phishing") { phishing = phishing + 1; }
    if (a.tipo_amenaza === "acceso_remoto") { accesos = accesos + 1; }
    if (a.tipo_amenaza === "malware") { malware = malware + 1; }
  });

  // Alertas de alto riesgo (las que requieren atencion).
  let altas = 0;
  alertas.forEach(function (a) {
    if (a.nivel_severidad === "alto") { altas = altas + 1; }
  });

  // Las 6 mas recientes (ya vienen ordenadas por fecha descendente).
  const recientes = alertas.slice(0, 6);

  const tarjetas = [
    { etiqueta: "Total de alertas", valor: alertas.length, pie: altas + " de alto riesgo", color: "neutro" },
    { etiqueta: "Phishing", valor: phishing, pie: "Correos sospechosos", color: "primario" },
    { etiqueta: "Accesos remotos", valor: accesos, pie: "Conexiones no autorizadas", color: "admin" },
    { etiqueta: "Archivos maliciosos", valor: malware, pie: "Malware detectado", color: "activo" },
  ];

  return (
    <div className="panel">
      <header className="panel__cabecera">
        <h1 className="panel__titulo">
          {esAdmin ? "Panel de administración" : "Mi panel"}
        </h1>
        <p className="panel__subtitulo">
          {esAdmin
            ? "Resumen de todos los equipos monitoreados"
            : "Resumen de la seguridad de tu equipo"}
        </p>
      </header>

      <section className="panel__tarjetas">
        {tarjetas.map(function (t) {
          return (
            <div key={t.etiqueta} className={"panel__tarjeta panel__tarjeta--" + t.color}>
              <span className="panel__tarjeta-etiqueta">{t.etiqueta}</span>
              <span className="panel__tarjeta-valor">{t.valor}</span>
              <span className="panel__tarjeta-pie">{t.pie}</span>
            </div>
          );
        })}
      </section>

      <section className="panel__graficas">
        <GraficasAlertas alertas={alertas} />
        <GraficaDona alertas={alertas} />
      </section>

      <TarjetasEquipos
        equipos={equipos}
        alertas={alertas}
        titulo={esAdmin ? "Estado de equipos registrados" : "Mi equipo"}
      />

      <PanelEstado
        alertas={alertas}
        intervalo={intervalo}
        esAdmin={esAdmin}
        alGuardar={guardarIntervalo}
      />

      <section className="panel__recientes">
        <div className="panel__recientes-cabecera">
          <h2 className="panel__seccion-titulo">Alertas recientes</h2>
          <Link to="/historial" className="panel__enlace">Ver historial completo</Link>
        </div>

        {recientes.length === 0 ? (
          <p className="panel__vacio">Sin alertas registradas.</p>
        ) : (
          <ul className="panel__lista">
            {recientes.map(function (a) {
              const nivel = NIVEL_TEXTO[a.nivel_severidad] || a.nivel_severidad;
              return (
                <li key={a.id} className="panel__fila">
                  <span className={"panel__badge panel__badge--" + a.nivel_severidad}>{nivel}</span>
                  <span className="panel__fila-desc">{a.descripcion}</span>
                  <span className="panel__fila-equipo">{a.equipo}</span>
                  <span className="panel__fila-fecha">{formatearFecha(a.fecha)}</span>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
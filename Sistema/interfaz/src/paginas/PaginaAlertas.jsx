import { useState } from "react";
import { useAlertas } from "../datos/useAlertas";
import { TablaAlertas } from "../componentes/TablaAlertas";
import { DetalleAlerta } from "../componentes/DetalleAlerta";
import { FiltrosAlertas, FILTROS_VACIOS } from "../componentes/FiltrosAlertas";
import { ResumenConteos } from "../componentes/ResumenConteos";
import { Modal } from "../componentes/Modal";
import { useSesion } from "../sesion/ProveedorSesion";
import { exportarAlertasPdf } from "../utiles/exportarPdf";

const POR_PAGINA = 10;

export function PaginaAlertas() {
  const datos = useAlertas();
  const alertas = datos.alertas;
  const cargando = datos.cargando;
  const error = datos.error;
  const recargar = datos.recargar;
  const sesion = useSesion();
  const usuario = sesion.usuario;

  // Se guarda el ID, no la alerta.
  const estadoSeleccion = useState(null);
  const seleccionada = estadoSeleccion[0];
  const ponSeleccionada = estadoSeleccion[1];

  const estadoFiltros = useState(FILTROS_VACIOS);
  const filtros = estadoFiltros[0];
  const ponFiltros = estadoFiltros[1];

  const estadoPagina = useState(1);
  const pagina = estadoPagina[0];
  const ponPagina = estadoPagina[1];

  // Al cambiar cualquier filtro, se regresa a la primera pagina.
  function actualizarFiltros(nuevos) {
    ponFiltros(nuevos);
    ponPagina(1);
  }

  if (cargando) {
    return <p className="app__estado">Cargando alertas…</p>;
  }

  if (error) {
    return <p className="app__estado app__estado--error">Error: {error}</p>;
  }

  const alertaAbierta = alertas.find(function (a) {
    return a.id === seleccionada;
  });

  // Lista de equipos distintos que aparecen en las alertas (para el filtro).
  const equiposUnicos = [];
  alertas.forEach(function (a) {
    if (a.equipo && equiposUnicos.indexOf(a.equipo) === -1) {
      equiposUnicos.push(a.equipo);
    }
  });
  equiposUnicos.sort();

  // Dato derivado: alertas que pasan todos los filtros.
  const visibles = alertas.filter(function (a) {
    if (filtros.vector !== "todos" && a.tipo_amenaza !== filtros.vector) {
      return false;
    }
    if (filtros.nivel !== "todos" && a.nivel_severidad !== filtros.nivel) {
      return false;
    }
    if (filtros.equipo !== "todos" && a.equipo !== filtros.equipo) {
      return false;
    }
    if (filtros.texto !== "") {
      const buscado = filtros.texto.toLowerCase();
      const coincide =
        a.descripcion.toLowerCase().includes(buscado) ||
        a.equipo.toLowerCase().includes(buscado) ||
        a.id.toLowerCase().includes(buscado);
      if (!coincide) {
        return false;
      }
    }
    const dia = String(a.fecha || "").slice(0, 10);
    if (filtros.desde !== "" && dia < filtros.desde) {
      return false;
    }
    if (filtros.hasta !== "" && dia > filtros.hasta) {
      return false;
    }
    return true;
  });

  // Paginacion: se corta la lista visible en bloques de POR_PAGINA.
  const totalPaginas = Math.max(1, Math.ceil(visibles.length / POR_PAGINA));
  const paginaSegura = Math.min(pagina, totalPaginas);
  const inicio = (paginaSegura - 1) * POR_PAGINA;
  const paginadas = visibles.slice(inicio, inicio + POR_PAGINA);

  return (
    <div className="alertas">
      <section className="alertas__lista">
        <h2 className="app__titulo">
          Historial de alertas
          <span className="app__sufijo">
            {visibles.length === alertas.length
              ? `${alertas.length} alertas`
              : `${visibles.length} de ${alertas.length}`}
          </span>
        </h2>

        <FiltrosAlertas
          filtros={filtros}
          ponFiltros={actualizarFiltros}
          equipos={equiposUnicos}
        />

        {usuario && usuario.rol === "administrador" ? (
          <div className="alertas__acciones">
            <button
              type="button"
              className="alertas__exportar"
              onClick={function () {
                const info = {
                  usuario: usuario ? usuario.nombre : "",
                  desde: filtros.desde,
                  hasta: filtros.hasta,
                };
                exportarAlertasPdf(visibles, info);
              }}
            >
              Exportar PDF
            </button>
          </div>
        ) : null}

        <ResumenConteos
          alertas={alertas}
          vectorActivo={filtros.vector}
          alElegir={function (clave) {
            actualizarFiltros({ ...filtros, vector: clave });
          }}
        />

        <TablaAlertas
          alertas={paginadas}
          seleccionada={seleccionada}
          alSeleccionar={ponSeleccionada}
        />

        {visibles.length > 0 ? (
          <div className="alertas__paginacion">
            <span className="alertas__conteo">
              Mostrando {paginadas.length} de {visibles.length}
            </span>
            <div className="alertas__paginas">
              <button
                type="button"
                className="alertas__pagina-boton"
                disabled={paginaSegura <= 1}
                onClick={function () {
                  ponPagina(paginaSegura - 1);
                }}
              >
                Anterior
              </button>
              <span className="alertas__pagina-actual">
                {paginaSegura} / {totalPaginas}
              </span>
              <button
                type="button"
                className="alertas__pagina-boton"
                disabled={paginaSegura >= totalPaginas}
                onClick={function () {
                  ponPagina(paginaSegura + 1);
                }}
              >
                Siguiente
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {alertaAbierta ? (
        <Modal alCerrar={function () { ponSeleccionada(null); }}>
          <DetalleAlerta
            alerta={alertaAbierta}
            puedeExportar={usuario && usuario.rol === "administrador"}
            alVerEquipo={function (equipo) {
              actualizarFiltros({ ...filtros, equipo: equipo });
              ponSeleccionada(null);
            }}
            alMarcarFalsoPositivo={async function (id) {
              const sesionCruda = localStorage.getItem("tl_sesion");
              const s = sesionCruda ? JSON.parse(sesionCruda) : null;
              const token = s ? s.token : "";
              await fetch("/api/falso_positivo", {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  Authorization: "Bearer " + token,
                },
                body: JSON.stringify({ id: id }),
              });
              ponSeleccionada(null);
              recargar();
            }}
          />
        </Modal>
      ) : null}
    </div>
  );
}
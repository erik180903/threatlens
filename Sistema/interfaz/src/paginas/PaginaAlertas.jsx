import { useState } from "react";
import { useAlertas } from "../datos/useAlertas";
import { TablaAlertas } from "../componentes/TablaAlertas";
import { DetalleAlerta } from "../componentes/DetalleAlerta";
import { FiltrosAlertas, FILTROS_VACIOS } from "../componentes/FiltrosAlertas";
import { ResumenConteos } from "../componentes/ResumenConteos";
import { Modal } from "../componentes/Modal";
import { GraficasAlertas } from "../componentes/GraficasAlertas";
import { useSesion } from "../sesion/ProveedorSesion";
import { exportarAlertasPdf } from "../utiles/exportarPdf";

export function PaginaAlertas() {
  const datos = useAlertas();
  const alertas = datos.alertas;
  const cargando = datos.cargando;
  const error = datos.error;
  const sesion = useSesion();
  const usuario = sesion.usuario;

  // Se guarda el ID, no la alerta.
  const estadoSeleccion = useState(null);
  const seleccionada = estadoSeleccion[0];
  const ponSeleccionada = estadoSeleccion[1];

  const estadoFiltros = useState(FILTROS_VACIOS);
  const filtros = estadoFiltros[0];
  const ponFiltros = estadoFiltros[1];

  if (cargando) {
    return <p className="app__estado">Cargando alertas…</p>;
  }

  if (error) {
    return <p className="app__estado app__estado--error">Error: {error}</p>;
  }

  const alertaAbierta = alertas.find(function (a) {
    return a.id === seleccionada;
  });

  // Dato derivado: se recalcula en cada pintado a partir de las alertas
  // y los filtros. No es estado porque no es informacion nueva.
  const visibles = alertas.filter(function (a) {
    if (filtros.vector !== "todos" && a.tipo_amenaza !== filtros.vector) {
      return false;
    }

    if (filtros.nivel !== "todos" && a.nivel_severidad !== filtros.nivel) {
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

  return (
    <div className="alertas">
      <GraficasAlertas alertas={alertas} />
      <section className="alertas__lista">
        <h2 className="app__titulo">
          Historial de alertas
          <span className="app__sufijo">
            {visibles.length === alertas.length
              ? `${alertas.length} alertas`
              : `${visibles.length} de ${alertas.length}`}
          </span>
        </h2>

        <FiltrosAlertas filtros={filtros} ponFiltros={ponFiltros} />
        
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
            ponFiltros({ ...filtros, vector: clave });
          }}
        />

        <TablaAlertas
          alertas={visibles}
          seleccionada={seleccionada}
          alSeleccionar={ponSeleccionada}
        />
      </section>

      {alertaAbierta ? (
        <Modal alCerrar={function () { ponSeleccionada(null); }}>
          <DetalleAlerta
            alerta={alertaAbierta}
            puedeExportar={usuario && usuario.rol === "administrador"}
          />
        </Modal>
      ) : null}
    </div>
  );
}
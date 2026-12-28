import { useState, useEffect } from "react";
import { formatearFecha } from "../utiles/fecha";
import "./PanelEstado.css";

export function PanelEstado(props) {
  const alertas = props.alertas;
  const intervalo = props.intervalo;
  const esAdmin = props.esAdmin;
  const alGuardar = props.alGuardar;

  const estadoValor = useState(intervalo);
  const valor = estadoValor[0];
  const ponValor = estadoValor[1];

  const estadoMsg = useState("");
  const msg = estadoMsg[0];
  const ponMsg = estadoMsg[1];

  // Cuando el intervalo real termina de cargar, sincroniza el campo.
  useEffect(function () {
    ponValor(intervalo);
  }, [intervalo]);

  // Ultima deteccion = fecha de la alerta mas reciente (vienen ordenadas).
  let ultima = "—";
  if (alertas.length > 0 && alertas[0].fecha) {
    ultima = formatearFecha(alertas[0].fecha);
  }

  async function alGuardarClic() {
    ponMsg("");
    try {
      await alGuardar(Number(valor));
      ponMsg("Guardado");
    } catch (e) {
      ponMsg("Error al guardar");
    }
  }

  return (
    <section className="estado">
      <h2 className="estado__titulo">Estado del sistema</h2>

      <div className="estado__fila">
        <span className="estado__etq">Microsoft Defender</span>
        <span className="estado__badge estado__badge--on">Activo</span>
      </div>

      <div className="estado__fila">
        <span className="estado__etq">Modelo ML</span>
        <span className="estado__badge estado__badge--on">Activo</span>
      </div>

      <div className="estado__fila">
        <span className="estado__etq">Intervalo de análisis</span>
        {esAdmin ? (
          <span className="estado__editar">
            <input
              type="number"
              min="1"
              max="1440"
              value={valor}
              onChange={function (e) {
                ponValor(e.target.value);
              }}
            />
            <span className="estado__min">min</span>
            <button type="button" className="estado__boton" onClick={alGuardarClic}>
              Guardar
            </button>
            {msg ? <span className="estado__msg">{msg}</span> : null}
          </span>
        ) : (
          <span className="estado__valor">{intervalo} min</span>
        )}
      </div>

      <div className="estado__fila">
        <span className="estado__etq">Última detección</span>
        <span className="estado__valor">{ultima}</span>
      </div>
    </section>
  );
}
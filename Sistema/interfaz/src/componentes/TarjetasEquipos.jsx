import "./TarjetasEquipos.css";

export function TarjetasEquipos(props) {
  const equipos = props.equipos;
  const alertas = props.alertas;
  const titulo = props.titulo;

  // Cuenta cuantas alertas tiene cada equipo (por su host).
  const conteos = {};
  alertas.forEach(function (a) {
    const h = a.equipo;
    if (conteos[h] === undefined) {
      conteos[h] = 0;
    }
    conteos[h] = conteos[h] + 1;
  });

  return (
    <section className="equiposd">
      <h2 className="equiposd__titulo">{titulo}</h2>
      {equipos.length === 0 ? (
        <p className="equiposd__vacio">No hay equipos registrados.</p>
      ) : (
        <div className="equiposd__grid">
          {equipos.map(function (eq) {
            const num = conteos[eq.host] || 0;
            const activo = (eq.estado || "Activo") === "Activo";
            let textoAlertas = "Sin alertas";
            if (num === 1) {
              textoAlertas = "1 alerta";
            } else if (num > 1) {
              textoAlertas = num + " alertas";
            }
            return (
              <div key={eq.host} className="equiposd__tarjeta">
                <div className="equiposd__fila-top">
                  <span
                    className={
                      activo
                        ? "equiposd__estado equiposd__estado--on"
                        : "equiposd__estado equiposd__estado--off"
                    }
                  >
                    ● {eq.estado || "Activo"}
                  </span>
                  <span
                    className={
                      num > 0
                        ? "equiposd__alertas equiposd__alertas--hay"
                        : "equiposd__alertas"
                    }
                  >
                    {textoAlertas}
                  </span>
                </div>
                <div className="equiposd__host">{eq.host}</div>
                <div className="equiposd__meta">{eq.ip}</div>
                <div className="equiposd__meta">{eq.usuario || "Sin asignar"}</div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
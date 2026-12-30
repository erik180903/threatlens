import { useEffect, useState } from "react";

export function useAlertas() {
  const estadoAlertas = useState([]);
  const alertas = estadoAlertas[0];
  const ponAlertas = estadoAlertas[1];

  const estadoCargando = useState(true);
  const cargando = estadoCargando[0];
  const ponCargando = estadoCargando[1];

  const estadoError = useState(null);
  const error = estadoError[0];
  const ponError = estadoError[1];

  // Cambiar este numero vuelve a disparar la descarga (sirve para refrescar
  // despues de marcar un falso positivo, por ejemplo).
  const estadoRecarga = useState(0);
  const recarga = estadoRecarga[0];
  const ponRecarga = estadoRecarga[1];

  useEffect(function () {
    let vigente = true;

    async function cargar() {
      try {
        const sesionCruda = localStorage.getItem("tl_sesion");
        const sesion = sesionCruda ? JSON.parse(sesionCruda) : null;
        const token = sesion ? sesion.token : "";

        const respuesta = await fetch("/api/alertas", {
          headers: { Authorization: "Bearer " + token },
        });

        if (!respuesta.ok) {
          throw new Error(`/api/alertas respondio ${respuesta.status}`);
        }

        const todas = await respuesta.json();

        if (vigente) {
          ponAlertas(todas);
          ponCargando(false);
        }
      } catch (e) {
        if (vigente) {
          ponError(e.message);
          ponCargando(false);
        }
      }
    }

    cargar();

    return function () {
      vigente = false;
    };
  }, [recarga]);

  function recargar() {
    ponRecarga(recarga + 1);
  }

  return { alertas, cargando, error, recargar };
}
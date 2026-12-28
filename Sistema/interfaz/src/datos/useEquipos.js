import { useEffect, useState } from "react";

// Lee /api/equipos con el token de la sesion. El backend ya decide: el admin
// recibe todos los equipos y un usuario personal solo los suyos.
export function useEquipos() {
  const estadoEquipos = useState([]);
  const equipos = estadoEquipos[0];
  const ponEquipos = estadoEquipos[1];

  const estadoCargando = useState(true);
  const cargando = estadoCargando[0];
  const ponCargando = estadoCargando[1];

  const estadoError = useState(null);
  const error = estadoError[0];
  const ponError = estadoError[1];

  useEffect(function () {
    let vigente = true;

    async function cargar() {
      try {
        const sesionCruda = localStorage.getItem("tl_sesion");
        const sesion = sesionCruda ? JSON.parse(sesionCruda) : null;
        const token = sesion ? sesion.token : "";

        const respuesta = await fetch("/api/equipos", {
          headers: { Authorization: "Bearer " + token },
        });

        if (!respuesta.ok) {
          throw new Error("/api/equipos respondio " + respuesta.status);
        }

        const lista = await respuesta.json();
        if (vigente) {
          ponEquipos(lista);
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
  }, []);

  return { equipos, cargando, error };
}
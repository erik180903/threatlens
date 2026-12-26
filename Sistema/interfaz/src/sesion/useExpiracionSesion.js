import { useEffect, useRef } from "react";

// Minutos de inactividad permitidos antes de cerrar la sesion (RF17: 30 min).
const LIMITE_MS = 30 * 1000;

// Eventos que cuentan como actividad del usuario.
//const EVENTOS = ["mousedown", "keydown", "scroll", "touchstart", "mousemove"];
const EVENTOS = ["mousedown", "keydown"];

// Cierra la sesion tras 30 min sin actividad. Guarda la hora de la ultima
// actividad y la revisa cada 30 s; asi funciona aunque la pestana se haya
// suspendido (dormir el equipo), no solo con un temporizador simple.
export function useExpiracionSesion(alExpirar) {
  const ultimaActividad = useRef(Date.now());

  // Se guarda la funcion en un ref para que el temporizador siempre use la
  // version mas reciente, sin tener que reiniciar los escuchas en cada render.
  const alExpirarRef = useRef(alExpirar);
  alExpirarRef.current = alExpirar;

  useEffect(function () {
    function registrarActividad() {
      ultimaActividad.current = Date.now();
    }

    EVENTOS.forEach(function (nombre) {
      window.addEventListener(nombre, registrarActividad);
    });

    const revisor = setInterval(function () {
      const inactivo = Date.now() - ultimaActividad.current;
      console.log("inactivo (ms):", inactivo);
      if (inactivo >= LIMITE_MS) {
        alExpirarRef.current();
      }
    }, 2 * 1000);

    // Limpieza: quitar escuchas y detener el revisor al desmontar.
    return function () {
      EVENTOS.forEach(function (nombre) {
        window.removeEventListener(nombre, registrarActividad);
      });
      clearInterval(revisor);
    };
  }, []);
}
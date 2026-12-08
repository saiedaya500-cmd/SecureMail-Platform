// Test de charge de SecureMail (environ 3 minutes).
// Lancement : docker compose --profile loadtest run --rm k6
import http from "k6/http";
import { check, fail, sleep } from "k6";

const BASE_URL = __ENV.BASE_URL || "http://securemail:5000";
const USERS = Number(__ENV.USERS || 40);

export const options = {
  stages: [
    { duration: "30s", target: Math.ceil(USERS / 4) }, // arrivée progressive
    { duration: "30s", target: USERS }, // montée en charge
    { duration: "90s", target: USERS }, // charge maximale
    { duration: "30s", target: 0 }, // retour au calme
  ],
  thresholds: {
    http_req_failed: ["rate<0.01"], // moins de 1 % d'erreurs
    http_req_duration: ["p(95)<1000"], // 95 % des réponses en moins d'une seconde
  },
};

function csrfToken(response) {
  return response.html().find("input[name=csrf_token]").attr("value");
}

// Une seule connexion, partagée par tous les utilisateurs virtuels : des dizaines
// de connexions simultanées au même compte déclencheraient la protection brute force.
export function setup() {
  const page = http.get(`${BASE_URL}/login`);
  const response = http.post(
    `${BASE_URL}/login`,
    { username: "aya", password: "SecureMail123!", csrf_token: csrfToken(page) },
    { redirects: 0 },
  );

  if (response.status !== 302) {
    fail(`Connexion impossible (HTTP ${response.status})`);
  }
  return { session: response.cookies.session[0].value };
}

export default function (data) {
  const params = { cookies: { session: data.session } };

  const inbox = http.get(`${BASE_URL}/inbox`, params);
  check(inbox, { "boîte de réception affichée": (r) => r.status === 200 && r.url.endsWith("/inbox") });
  sleep(Math.random() * 0.5 + 0.2);

  const compose = http.get(`${BASE_URL}/compose`, params);
  check(compose, { "formulaire affiché": (r) => r.status === 200 });

  // Un utilisateur sur dix envoie un message, à un compte fictif : ta boîte reste propre.
  if (Math.random() < 0.1) {
    const sent = http.post(
      `${BASE_URL}/compose`,
      {
        recipient: "k6-test",
        subject: "Test de charge",
        body: "Message envoyé par k6",
        csrf_token: csrfToken(compose),
      },
      Object.assign({ redirects: 0 }, params),
    );
    check(sent, { "message envoyé": (r) => r.status === 302 });
  }
  sleep(Math.random() * 0.5 + 0.2);
}

/*
*******************************************************************
providers/mail/mail.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
export async function useMail(app, mailSettings = {}) {
  const pn = `${mailSettings.provider || "default"}MailProvider`;
  const handlerName = pn.charAt(0).toUpperCase() + pn.slice(1);

  let perDay = 0,
    perHour = 0,
    perMinute = 0;
  const limit = {
    maxEmailsPerDay: mailSettings.limit?.maxEmailsPerDay ?? Infinity,
    maxEmailsPerHour: mailSettings.limit?.maxEmailsPerHour ?? Infinity,
    maxEmailsPerMinute: mailSettings.limit?.maxEmailsPerMinute ?? Infinity,
  };
  app.mail = new (await import(`./${pn}.js`))[handlerName](app, mailSettings);
  if (typeof app.mail.send === "function") {
    const originalSend = app.mail.send.bind(app.mail);
    app.mail.send = async (to, subject, content, passthrough) => {
      if (
        perDay >= limit.maxEmailsPerDay ||
        perHour >= limit.maxEmailsPerHour ||
        perMinute >= limit.maxEmailsPerMinute
      ) {
        app.logger
          .getLogger("mail")
          .warn(
            `Limit reached for sending emails. Current limit: Day(${limit.maxEmailsPerDay}), Hour(${limit.maxEmailsPerHour}), Minute(${limit.maxEmailsPerMinute})`
          );
        return false;
      }
      perDay++;
      perHour++;
      perMinute++;
      return await originalSend(to, subject, content, passthrough);
    };
  }

  setInterval(() => {
    perMinute = 0;
  }, 1000 * 60);
  setInterval(() => {
    perHour = 0;
  }, 1000 * 60 * 60);
  setInterval(() => {
    perDay = 0;
  }, 1000 * 60 * 60 * 24);
}

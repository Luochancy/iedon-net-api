/*
*******************************************************************
providers/fetch/defaultFetchProvider.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
export class DefaultFetchProvider {
  constructor(app, fetchSettings) {
    this.app = app;
    this.fetchSettings = fetchSettings;
    this.logger = this.app.logger.getLogger('fetch');
  }

  async send(url, options = {}, dataType = 'json') {
    const defaultOptions = this.fetchSettings.fetch.options || {};
    const { headers: defaultHeaders, ...restDefaultOptions } = defaultOptions;
    const { headers: callerHeaders, ...restCallerOptions } = options;

    // Defaults first so per-request options/headers (e.g. Authorization, timeout) take precedence
    const finalOptions = {
      ...restDefaultOptions,
      ...restCallerOptions,
    };
    if (defaultHeaders || callerHeaders) {
      finalOptions.headers = {
        ...(defaultHeaders || {}),
        ...(callerHeaders || {}),
      };
    }

    const { timeout = 10000, ...fetchOptions } = finalOptions;
    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), timeout);

    try {
      const response = await fetch(new URL(url), {
        ...fetchOptions,
        signal: controller.signal,
      });
      if (response.status !== 200 && this.fetchSettings.logging) {
        this.logger.warn(`[DefaultRequestProvider] Got HTTP Status ${response.status} for request ${url}`);
      }
      const result = {
        status: response.status
      };
      switch (dataType) {
        case 'json': result.data = await response.json(); break;
        case 'xml':
        case 'html':
        case 'text':
          result.data = await response.text();
          break;
        default: case 'blob': result.data = await response.blob(); break;
      };
      return result;
    } catch (error) {
      if (this.fetchSettings.logging) this.logger.error(error);
      return null;
    } finally {
      clearTimeout(id);
    }
  }

  async get(url, dataType = 'json', options = {}) {
    const finalOptions = { ...options, method: 'GET' };
    return await this.send(url, finalOptions, dataType);
  }
  async post(url, data, dataType = 'json', options = {}) {
    let _data = data;
    if (dataType === 'json') {
      if (typeof _data !== 'string') _data = JSON.stringify(data);
    }
    const { headers: callerHeaders, ...restCallerOptions } = options;
    const POST_OPTIONS = {
      ...restCallerOptions,
      method: 'POST',
      body: _data,
      headers: {
        'Content-Type': this.getContentType(dataType),
        ...(callerHeaders || {}),
      },
    };

    return await this.send(url, POST_OPTIONS, dataType);
  }

  getContentType(dataType) {
    switch (dataType) {
      case 'json': return 'application/json';
      case 'html': return 'text/html';
      case 'text': return 'text/plain';
      case 'xml': return 'application/xml';
      case 'form': return 'application/x-www-form-urlencoded';
      default: case 'blob': return 'application/octet-stream';
    }
  }
}

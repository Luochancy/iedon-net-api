# *******************************************************************
# Dockerfile
#
# Copyright (C) 2024 iEdon
# Copyright (C) 2026 Luochancy
#
# This file is part of a project derived from iedon-net-api.
# Modified by Luochancy on 2026-06.
#
# Licensed under the GNU General Public License v3.0.
# See the LICENSE file in the project root for details.
# *******************************************************************
# use the official Bun image
# see all versions at https://hub.docker.com/r/oven/bun/tags
FROM oven/bun:1 AS base
WORKDIR /usr/src/app

# install production dependencies into temp directory
# this will cache them and speed up future builds
FROM base AS install
RUN mkdir -p /temp/prod
COPY package.json bun.lock* /temp/prod/
RUN cd /temp/prod && bun install --production

# copy source code and production dependencies into final image
FROM base AS release
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
COPY . .
COPY --from=install /temp/prod/node_modules node_modules

# run the app
EXPOSE 3000
ENTRYPOINT [ "bun", "run", "prod" ]
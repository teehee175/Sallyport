-- Manual alternative to `sallyport-ctl provision-db` for a remote PostgreSQL server.
-- Run as a superuser, replacing the passwords, then put the URLs in /etc/sallyport/*.env:
--   web.env        SALLYPORT_DB_URL / SALLYPORT_LOG_DB_URL = postgresql+psycopg://sallyport_web:PW@HOST:5432/sallyport?sslmode=require
--   collector.env  ... sallyport_collector ...
--   agent.env      ... sallyport_agent ...
--   owner.env      SALLYPORT_OWNER_DB_URL / SALLYPORT_OWNER_LOG_DB_URL = ... sallyport_owner ...
-- Then run `sallyport-ctl migrate`, which creates the tables and per-role grants.

CREATE ROLE sallyport_owner     LOGIN PASSWORD 'change-me-owner';
CREATE ROLE sallyport_web       LOGIN PASSWORD 'change-me-web';
CREATE ROLE sallyport_agent     LOGIN PASSWORD 'change-me-agent';
CREATE ROLE sallyport_collector LOGIN PASSWORD 'change-me-collector';
CREATE DATABASE sallyport OWNER sallyport_owner;
REVOKE ALL ON DATABASE sallyport FROM PUBLIC;
GRANT CONNECT ON DATABASE sallyport TO sallyport_web, sallyport_agent, sallyport_collector;

-- pg_hba.conf on the server, e.g.:
--   hostssl sallyport sallyport_owner,sallyport_web,sallyport_agent,sallyport_collector 192.168.1.10/32 scram-sha-256

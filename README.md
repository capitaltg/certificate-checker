Certificate Checker
=================

Configuring certificate and certificate chains for secure communications can be challenging.  This is true for static-content web servers, Java-based REST micro-services, and numerous applications that leverage TLS for secure client communications.  Applications include reverse proxies, Jetty and Tomcat, Apache Kafka, Solr and Elasticsearch, Hadoop clusters, Splunk, Nexus or Artifactory repositories, Jenkins, load balancers, and many, many more.  Configuring clients of these services can often also be complicated because it is difficult to understand what certificates the service presents and which certificates should be added to the client's trust store (if the service uses a CA that isn't included in the OS, JRE, or runtime platform).

Certificate Checker provides an easy-to-use solution to check certificates, certificate chains, and TLS configurations.  To run Certificate Checker for publicly-accessible web sites you can go to: https://certchecker.app and enter in there a URL to check.

Users can easily run Certificate Checker in an internal network to validate or troubleshoot their TLS configuration. To run it on a local network you can run the Docker image as described below.  You can also build the application and deploy it on an existing server.

## Developing Certificate Checker

Certificate Checker is written using Java and Spring Boot for the back-end API and Angular for the front end.

### Running Thea locally
You can run the backend Thea API service locally by running `TheaServer.java` in Eclipse or by running `./gradlew bootRun`.  To run the front-end application locally, run `ng serve --proxy-config proxy.conf.json`.  That will start a local development server and will also proxy all requests made to `/api` to the backend service, which should now be running on port 8080.

### Running Thea locally with Docker Compose
A `docker-compose.yml` is included for spinning up a full local development stack — the Angular dev server, the Spring Boot API (with hot reload), and a Postgres database — without installing the toolchains on your host:

```
docker compose up
```

Once the containers are running, point your browser to http://localhost:4200. The Angular dev server proxies all `/api` requests to the backend API, which runs on http://localhost:8080. Source for both the UI and API is bind-mounted into the containers, so changes you make on the host are picked up automatically.

The first startup is slow because it downloads npm and Gradle dependencies inside the containers; subsequent starts reuse the cached volumes.

If you already have Postgres running on your host and would rather use it than the bundled `postgres` container, create a `docker-compose.override.yml` (it is git-ignored, so it won't be committed). Docker Compose merges it automatically:

```yaml
services:
  thea-api:
    environment:
      SPRING_DATASOURCE_URL: jdbc:postgresql://host.docker.internal:5432/thea
      SPRING_DATASOURCE_USERNAME: thea
      SPRING_DATASOURCE_PASSWORD: thea
    extra_hosts:
      - "host.docker.internal:host-gateway"
    depends_on: !reset []
  postgres:
    profiles: ["bundled-db"]
```

Adjust the database name, username, and password to match your local Postgres.

### Testing
`scripts/smoke-test.sh` builds and tests the whole application the same way CI does, then boots the production Docker image against a throwaway Postgres database and checks the API and UI end to end. It only needs Docker, `curl` and `jq`:

```
./scripts/smoke-test.sh           # build, unit tests, boot, end-to-end checks
./scripts/smoke-test.sh --keep    # ...and leave it running at http://localhost:18080 to click around
./scripts/smoke-test.sh --scan    # ...and scan the image with Trivy (as CI does)
./scripts/smoke-test.sh --no-build  # re-run the checks against the last built image
```

The end-to-end checks look up real hosts (example.com, expired.badssl.com), so they need internet access. API responses are saved to `scripts/.smoke-output/` so you can diff them between runs.

To run only the unit tests: `./gradlew test` in `thea-api`, and `npm test` in `thea-ui`.

### Design
UI design components use [Bootstrap](https://getbootstrap.com) with the Flatly theme found [here](https://bootswatch.com/flatly/).

## With Docker
To get Certificate Checker up and running quickly with [Docker](https://www.docker.com/), you can run:

```
docker run -it -p 8080:8080 public.ecr.aws/capitaltg/thea
```

Then, point your browser to http://localhost:8080. This command will run Certificate Checker using an embedded h2 database.  You can also run Certificate Checker with a real database connection. For a MySQL database, you can use the following syntax: 

```
docker run -d -p 8080:8080 --env-file thea.env capitaltg/thea
```

where thea.env contains (MySQL):

```
SPRING_DATASOURCE_DRIVER_CLASS_NAME=com.mysql.cj.jdbc.Driver
SPRING_DATASOURCE_URL=jdbc:mysql://some-database.us-east-1.rds.amazonaws.com:3306/thea
SPRING_DATASOURCE_USERNAME=<db-username>
SPRING_DATASOURCE_PASSWORD=<db-password>
```

or (postgres):

```
SPRING_DATASOURCE_DRIVER_CLASS_NAME=org.postgresql.Driver
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/postgres
SPRING_DATASOURCE_USERNAME=postgres
SPRING_DATASOURCE_PASSWORD=password
```

Certificate Checker comes bundled with the MySQL and Postgres JDBC drivers.  You can add another JDBC driver to the lib folder and adjust the environment variables file accordingly.

To add additional trusted anchor CAs, you can create a new Docker image with the following Dockerfile:

```
FROM capitaltg/thea:latest
COPY some-certificate.cer /tmp/some-certificate.cer
USER root
RUN keytool -import -trustcacerts -cacerts \
     -noprompt -storepass changeit \
     -file /tmp/some-certificate.cer -alias some-alias
USER ctg
```

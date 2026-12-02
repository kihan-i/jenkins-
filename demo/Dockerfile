FROM eclipse-temurin:21-jre

WORKDIR /app

RUN pip install --no-cache-dir \
    PyYAML==5.3.1 \
    urllib3==1.25.8 \
    flask==0.12.2

COPY target/demo-0.0.1-SNAPSHOT.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
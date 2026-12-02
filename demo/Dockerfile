#FROM eclipse-temurin:21-jre

FROM openjdk:11-jre-buster

WORKDIR /app

COPY target/demo-0.0.1-SNAPSHOT.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
# Wiremock-based Early Payin Transformer

The Wiremock-based Early Payin Transformer is a Java application designed to mock and transform HTTP responses for early payin requests in a financial system. It provides a flexible and customizable way to simulate API responses, particularly for the "submitEPIRequest" and "getEPIRequestStatus" endpoints.

This project utilizes the WireMock library to create mock HTTP services, allowing developers to test their applications against simulated API responses. The transformer is specifically tailored to handle encrypted request and response bodies, providing a realistic simulation of secure financial transactions.

## Repository Structure

```
.
├── pom.xml
├── src
│   ├── main
│   │   └── java
│   │       └── com
│   │           └── gtl
│   │               └── wiremocker
│   │                   ├── EarlyPayinTransformer.java
│   │                   └── WiremockerApplication.java
│   └── test
│       └── java
│           └── com
│               └── gtl
│                   └── wiremocker
│                       └── WiremockerApplicationTests.java
```

### Key Files:
- `pom.xml`: Maven project configuration file
- `src/main/java/com/gtl/wiremocker/EarlyPayinTransformer.java`: Main implementation of the response transformer
- `src/main/java/com/gtl/wiremocker/WiremockerApplication.java`: Entry point for the Spring Boot application (currently commented out)

## Usage Instructions

### Prerequisites
- Java 1.8 or higher
- Maven 3.x

### Installation

1. Clone the repository:
   ```
   git clone <repository-url>
   cd wiremocker
   ```

2. Build the project:
   ```
   mvn clean package
   ```

This will create an uber-JAR file in the `target` directory.

### Running the Application

To run the Wiremock server with the Early Payin Transformer:

```
java -cp target/wiremocker-1.0-SNAPSHOT.jar com.github.tomakehurst.wiremock.standalone.WireMockServerRunner --extensions com.gtl.wiremocker.EarlyPayinTransformer
```

### Configuration

The transformer is configured to work with specific endpoints:

- `submitEPIRequest`: Handles submission of early payin requests
- `getEPIRequestStatus`: Retrieves the status of a previously submitted request

### Integration

To integrate this transformer into your Wiremock setup:

1. Ensure the JAR file is in the classpath when starting Wiremock.
2. In your Wiremock stubs, reference the transformer using its name:

```json
{
  "request": {
    "url": "/submitEPIRequest",
    "method": "POST"
  },
  "response": {
    "status": 200,
    "transformers": ["earlypayin-transformer"]
  }
}
```

### Troubleshooting

Common issues and solutions:

1. ClassNotFoundException:
   - Problem: Java cannot find the EarlyPayinTransformer class.
   - Solution: Ensure the JAR file is correctly referenced in the classpath.

2. Encryption/Decryption Errors:
   - Problem: Issues with encrypting or decrypting request/response bodies.
   - Solution: Verify that the encryption key is correctly set and accessible.

3. Cache-related Issues:
   - Problem: Unexpected behavior related to caching of responses.
   - Solution: Clear the cache by sending a request to a non-matching URL.

For debugging:
- Enable verbose logging by adding the `--verbose` flag when starting Wiremock.
- Check the console output for detailed information on request processing and any errors.

## Data Flow

The Early Payin Transformer processes requests and responses in the following manner:

1. Incoming Request -> 2. Decrypt Request Body -> 3. Process Request ->
4. Generate Response -> 5. Encrypt Response -> 6. Send Response

For "submitEPIRequest":
- Decrypts the request body
- Generates a callback response
- Stores the callback in a cache
- Triggers an external callback
- Encrypts and returns the modified response

For "getEPIRequestStatus":
- Retrieves the cached callback response
- Returns the cached response or an error if not found

```
[Client] -> [Wiremock] -> [EarlyPayinTransformer]
                               |
                               v
                         [Decrypt/Encrypt]
                               |
                               v
                         [Process Request]
                               |
                               v
                         [Generate Response]
                               |
                               v
[Client] <- [Wiremock] <- [EarlyPayinTransformer]
```

Note: The transformer handles encryption and decryption of request and response bodies to simulate secure communication.
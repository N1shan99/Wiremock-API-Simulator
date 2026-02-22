package com.gtl.wiremocker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.tomakehurst.wiremock.common.FileSource;
import com.github.tomakehurst.wiremock.extension.Parameters;
import com.github.tomakehurst.wiremock.http.Response;
import com.github.tomakehurst.wiremock.http.Request;
import com.github.tomakehurst.wiremock.extension.ResponseTransformer;
import org.asynchttpclient.*;
import org.json.JSONObject;

import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HashSet;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.*;
import java.util.logging.Logger;

public class EarlyPayinTransformer extends ResponseTransformer {

    private static byte[] key;
    private static SecureRandom secureRandom = new SecureRandom();
    private static final HashSet<Integer> generatedNumbers = new HashSet<>();
    private static final Random random = new Random();
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final ConcurrentHashMap<String, JSONObject> cache = new ConcurrentHashMap<>();
    private static final Logger logger = Logger.getLogger(EarlyPayinTransformer.class.getName());
//    private static final Cache<String, JSONObject> cache = Caffeine.newBuilder()
//            .maximumSize(1000) // Set maximum size
//            .expireAfterWrite(1, TimeUnit.DAYS) // Set expiration time
//            .build();

    @Override
    public String getName() {
        return "earlypayin-transformer";
    }

    @Override
    public boolean applyGlobally() {
        return false; // Apply only when explicitly referenced
    }

    @Override
    public Response transform(Request request, Response response, FileSource fileSource, Parameters parameters) {
        try {
            logger.info("......................................................................");
            System.out.println("transform : url  : "+request.getUrl());
            if (request.getUrl().toString().contains("submitEPIRequest")){
                String req_ref_num = request.getHeaders().getHeader("req_ref_num").firstValue();
                String cmBpIdHeader = request.getHeaders().getHeader("cm_bp_id").firstValue();
                String encryptedRequestBody = request.getBodyAsString();
//            ObjectMapper mapper2 = new ObjectMapper();
                JsonNode encReqJson = objectMapper.readTree(encryptedRequestBody);
                String decReqJson = encReqJson.path("epidata").asText();
                String signature = encReqJson.path("signature").asText();
                String decryptedRequestBody = decrypt(decReqJson);
                System.out.println("transform : submit : decryptedRequestBody  : " + decryptedRequestBody);
                System.out.println("transform : submit : req_ref_num  : " + req_ref_num);
                String callBackResponse = createCallbackResponse(decryptedRequestBody, req_ref_num);
                logger.info("transform : submit : callBackResponse  : " + callBackResponse);

                String encryptedResponseBody = response.getBodyAsString();
                String decryptedResponseBody = decrypt(encryptedResponseBody);
                System.out.println("transform : submit : decryptedResponseBody  : " + decryptedResponseBody);

                decryptedResponseBody = decryptedResponseBody.replaceAll("\"req_ref_num\":\"[^\"]*\"", "\"req_ref_num\":\"" + req_ref_num + "\"");
                decryptedResponseBody = decryptedResponseBody.replaceAll("\"resp_time\":\"[^\"]*\"", "\"resp_time\":\"" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss")) + "\"");

                JSONObject callBackJson = new JSONObject();
                callBackJson.put("epiresponse", encrypt(callBackResponse));
                callBackJson.put("signature", signature);
                cache.put(req_ref_num, callBackJson);
                triggerExternalCallback(callBackJson.toString(), req_ref_num);

                JSONObject orderResponse = new JSONObject();
                orderResponse.put("data", encrypt(decryptedResponseBody));
                orderResponse.put("signature", signature);

                return Response.Builder.like(response)
                        .but()
                        .body(orderResponse.toString())
                        .build();
            } else if(request.getUrl().contains("getEPIRequestStatus")) {
                System.out.println("Enquiry status : ");
                String req_ref_num = request.getHeaders().getHeader("req_ref_num").firstValue();
                System.out.println("Enquiry status : req_ref_num : "+req_ref_num);
                JSONObject callBackRes = null;
                if (cache.containsKey(req_ref_num)){
                    callBackRes = cache.get(req_ref_num);
                    cache.remove(req_ref_num);
                    System.out.println("Enquiry status : callBackRes : "+callBackRes);
                    return Response.Builder.like(response)
                            .but()
                            .body(callBackRes.toString())
                            .build();
                }else{
                    JSONObject json = new JSONObject();
                    json.put("epiresponse",encrypt("Key not Found"));
                    json.put("signature",encrypt("Key not Found"));
                    return Response.Builder.like(response)
                            .but()
                            .body(json.toString())
                            .build();
                }
            }else{
                cache.clear();
                System.out.println("Transform : Clear cache : ");
                return Response.Builder.like(response)
                        .but()
                        .body("Cache cleared")
                        .build();
            }
        } catch (Exception e) {
            return Response.Builder.like(response)
                    .but()
                    .body("Error in additional wiremock  jar")
                    .build();
        }
    }

//    public static String createCallbackResponse(String decryptedRequestBody, String reqRefNo){
//        try {
//            ObjectMapper mapper = new ObjectMapper();
//            JsonNode rootNode = mapper.readTree(decryptedRequestBody);
//            JsonNode clientDtlsArray = rootNode.path("client_dtls");
//            String outputJson = "";
//
//            if (clientDtlsArray.isArray() && clientDtlsArray.size() > 0) {
//                JsonNode clientDtls = clientDtlsArray.get(0);
//                String src_dp_id = clientDtls.path("src_dp_id").asText();
//                String src_clnt_id = clientDtls.path("src_clnt_id").asText();
//                String exctn_date = clientDtls.path("exctn_date").asText();
//                String setlmnt_num = clientDtls.path("setlmnt_num").asText();
//                String market_typ = clientDtls.path("market_typ").asText();
//                String edis_ref_num = clientDtls.path("edis_ref_num").asText();
//
//                JsonNode isinDtlsArray = clientDtls.path("isin_dtls");
//                ArrayNode newIsinDtlsArray = mapper.createArrayNode();
//
//                if (isinDtlsArray.isArray() && isinDtlsArray.size() > 0) {
//                    for (JsonNode isinDtls : isinDtlsArray) {
//                        String intrnlRefNum = isinDtls.path("intrnl_ref_num").asText();
//                        String isin = isinDtls.path("isin").asText();
//                        String quantity = isinDtls.path("quantity").asText();
//
//                        ObjectNode newIsin = mapper.createObjectNode();
//                        newIsin.put("isin", isin);
//                        newIsin.put("intrnl_ref_num", intrnlRefNum);
//                        newIsin.put("speede_instr_num", String.valueOf(generateUniqueFifteenDigitNumber()));
//                        newIsin.put("crnt_ordr_stts_instr", String.valueOf(generateUniqueTwoDigitNumber()));
//                        newIsin.put("accptd_qty", quantity);
//                        newIsin.put("rejctd_qty", "0");
//                        newIsin.set("error", mapper.createArrayNode());
//
//                        newIsinDtlsArray.add(newIsin);
//                    }
//                }
//
//                // Build the callback JSON structure
//                ObjectNode newJson = mapper.createObjectNode();
//                newJson.put("req_ref_num", reqRefNo);
//                newJson.put("resp_time", LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss")));
//                newJson.put("speede_tr_num", String.valueOf(generateUniqueSevenDigitNumber()));
//
//                ArrayNode statusArray = mapper.createArrayNode();
//                ObjectNode status = mapper.createObjectNode();
//                status.put("status_code", "0");
//                status.put("status_desc", "Accepted at Speede");
//                statusArray.add(status);
//                newJson.set("status", statusArray);
//
//                ArrayNode newClientDtlsArray = mapper.createArrayNode();
//                ObjectNode newClientDtls = mapper.createObjectNode();
//                newClientDtls.put("src_dp_id", src_dp_id);
//                newClientDtls.put("src_clnt_id", src_clnt_id);
//                newClientDtls.set("isin_dtls", newIsinDtlsArray);
//                newClientDtlsArray.add(newClientDtls);
//
//                newJson.set("client_dtls", newClientDtlsArray);
//                outputJson = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(newJson);
//                System.out.println("createCallbackResponse : outputJson : "+outputJson);
//            }
//            return outputJson;
//        }catch (Exception e){
//            System.out.println("Exception : " +e);
//            return "";
//        }
//    }

    public  String createCallbackResponse(String decryptedRequestBody, String reqRefNo) {
        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode rootNode = mapper.readTree(decryptedRequestBody);
            JsonNode clientDtlsArray = rootNode.path("client_dtls");
            String outputJson = "";

            if (clientDtlsArray.isArray() && clientDtlsArray.size() > 0) {
                // Array to hold the final client details
                ArrayNode newClientDtlsArray = mapper.createArrayNode();

                // Loop over each client details
                for (JsonNode clientDtls : clientDtlsArray) {
                    String src_dp_id = clientDtls.path("src_dp_id").asText();
                    String src_clnt_id = clientDtls.path("src_clnt_id").asText();

                    JsonNode isinDtlsArray = clientDtls.path("isin_dtls");
                    ArrayNode newIsinDtlsArray = mapper.createArrayNode();

                    // Loop over ISIN details and create new ISIN structure
                    if (isinDtlsArray.isArray() && isinDtlsArray.size() > 0) {
                        for (JsonNode isinDtls : isinDtlsArray) {
                            String isin = isinDtls.path("isin").asText();
                            String intrnlRefNum = isinDtls.path("intrnl_ref_num").asText();
                            String quantity = isinDtls.path("quantity").asText();

                            ObjectNode newIsin = mapper.createObjectNode();
                            newIsin.put("isin", isin);
                            newIsin.put("intrnl_ref_num", intrnlRefNum);
//                            newIsin.put("speede_instr_num", String.valueOf(generateUniqueFifteenDigitNumber())); // Generate unique 15 digit number
                            newIsin.put("speede_instr_num", "151515151515151"); // Generate unique 15 digit number
//                            newIsin.put("crnt_ordr_stts_instr", String.valueOf(generateUniqueTwoDigitNumber())); // Generate unique 2 digit number
                            newIsin.put("crnt_ordr_stts_instr", "22");
                            newIsin.put("accptd_qty", quantity);
                            newIsin.put("rejctd_qty", "0");
                            newIsin.set("error", mapper.createArrayNode());

                            newIsinDtlsArray.add(newIsin);
                        }
                    }

                    // Create the new client details object
                    ObjectNode newClientDtls = mapper.createObjectNode();
                    newClientDtls.put("src_dp_id", src_dp_id);
                    newClientDtls.put("src_clnt_id", src_clnt_id);
                    newClientDtls.set("isin_dtls", newIsinDtlsArray);

                    // Add client details to the client details array
                    newClientDtlsArray.add(newClientDtls);
                }

                // Build the final callback JSON structure
                ObjectNode finalJson = mapper.createObjectNode();
                finalJson.put("req_ref_num", reqRefNo);
                finalJson.put("resp_time", LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss")));
//                finalJson.put("speede_tr_num", String.valueOf(generateUniqueSevenDigitNumber())); // Generate a unique 7 digit number
                finalJson.put("speede_tr_num", "7777777"); // Generate a unique 7 digit number

                // Status array
                ArrayNode statusArray = mapper.createArrayNode();
                ObjectNode status = mapper.createObjectNode();
                status.put("status_code", "0");
                status.put("status_desc", "Accepted at Speede");
                statusArray.add(status);
                finalJson.set("status", statusArray);

                // Add the client details to the final JSON
                finalJson.set("client_dtls", newClientDtlsArray);

                // Convert to pretty JSON string
                outputJson = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(finalJson);
                System.out.println("createCallbackResponse : outputJson : " + outputJson);
            }

            return outputJson;
        } catch (Exception e) {
            System.out.println("Exception : " + e);
            return "";
        }
    }

    public  int generateUniqueSevenDigitNumber() {
        int number;
        do {
            number = 1000000 + random.nextInt(9000000); // Ensures a 7-digit number
        } while (generatedNumbers.contains(number));

        generatedNumbers.add(number);
        return number;
    }

    public  int generateUniqueTwoDigitNumber() {
        int number;
        do {
            number = 10 + random.nextInt(90); // Ensures a 2-digit number (10 to 99)
        } while (generatedNumbers.contains(number));

        generatedNumbers.add(number);
        return number;
    }

    public  long generateUniqueFifteenDigitNumber() {
        long number;
        do {
            number = (long) Math.pow(10, 14) + (long) (random.nextDouble() * Math.pow(10, 14)); // Ensures a 15-digit number
        } while (generatedNumbers.contains(number));

        generatedNumbers.add((int) number);
        return number;
    }

    public  String encrypt(String strToEncrypt) {

        String result = null;
        try {
            SecretKey aesEncryptionKey = new SecretKeySpec(getKey(), 0, getKey().length, "AES");
            byte[] iv = new byte[16];
            secureRandom.nextBytes(iv);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, aesEncryptionKey, ivSpec);
            byte[] cipherText = cipher.doFinal(strToEncrypt.getBytes("UTF-8"));
            String cipherTextStr = Base64.getEncoder().encodeToString(cipherText);
            String ivStr = Base64.getEncoder().encodeToString(iv);
            result = ivStr + ":" + cipherTextStr; // Using ":" as separator
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException
                | InvalidAlgorithmParameterException | IllegalBlockSizeException | BadPaddingException
                | IOException e) {
//            log.error("EncryptionUtil:decrypt:exception:{}", e);
            result = "{\"error\":\"Failed to Encrypt\"}";
        } catch (Exception e) {
//            log.error("EncryptionUtil:decrypt:exception:{}", e);
            result = "{\"error\":\"Failed to Encrypt\"}";
        }
        return result;

    }

    public  String decrypt(String cipherText) {
        String result = null;
        try {
            SecretKey aesEncryptionKey = new SecretKeySpec(getKey(), 0, getKey().length, "AES");
            String[] cipherTextParts = cipherText.split(":");
            byte[] base64DecodedEncBytes = Base64.getDecoder().decode(cipherTextParts[1]);
            byte[] base64DecodedIVBytes = Base64.getDecoder().decode(cipherTextParts[0]);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            IvParameterSpec ivSpec = new IvParameterSpec(base64DecodedIVBytes, 0, 16);
            cipher.init(Cipher.DECRYPT_MODE, aesEncryptionKey, ivSpec);
            byte[] decryptedBTxtBytesArray = cipher.doFinal(base64DecodedEncBytes);
            return new String(decryptedBTxtBytesArray, "UTF-8");
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException
                | InvalidAlgorithmParameterException | IllegalBlockSizeException | BadPaddingException
                | IOException e) {
            System.out.println("EncryptionUtil:decrypt:exception: "+ e);
            result = "{\"error\":\"Failed to Decrypt\"}";
        } catch (Exception e) {
            System.out.println("EncryptionUtil:decrypt:exception:  "+ e);
            result = "{\"error\":\"Failed to Decrypt\"}";
        }
        return result;
    }

    private static byte[] getKey() {
        return key=Base64.getDecoder().decode("XfoALY9t/CDp5/Cx97Wn5CRSgObgwIwM58y31wjPmoM=");
    }

    public void triggerExternalCallback(String body, String reqRefNum) throws IOException {
        System.out.println("triggerExternalCallback");
        ExecutorService executorService = Executors.newFixedThreadPool(100);  // Create a thread pool
        int ioThreadCount = 200; // Adjust the number of IO threads as needed
        AsyncHttpClientConfig clientConfig = new DefaultAsyncHttpClientConfig.Builder()
                .setIoThreadsCount(ioThreadCount) // Set number of IO threads
                .setMaxConnections(500)  // Max connections in the pool
                .setMaxConnectionsPerHost(100) // Max connections per host
                .setConnectTimeout(30000) // 30 seconds timeout
                .setRequestTimeout(30000) // 30 seconds for request
                .build();

        // Declare the client outside the try block to manage the lifecycle
        AsyncHttpClient client = Dsl.asyncHttpClient(clientConfig);

        try {
            Properties properties = new Properties();
            String externalAPIUrl = "";
            try (InputStream inputStream = EarlyPayinTransformer.class.getClassLoader().getResourceAsStream("application.properties")) {
                if (inputStream == null) {
                    System.err.println("triggerExternalCallback : Unable to find application.properties in src/main/resources");
                }
                properties.load(inputStream);
            } catch (Exception e) {
                System.err.println("triggerExternalCallback : Error reading application.properties: " + e.getMessage());
            }
            externalAPIUrl = properties.getProperty("app.url");
            System.out.println("triggerExternalCallback : url : "+externalAPIUrl);

//            String externalAPIUrl = "http://172.31.98.176:8081/early-payin-api/v1/earlyPayin/callback/_process";
//            String requestBody = String.format("{\"epiresponse\": \"%s\", \"signature\": \"%s\"}", "your-epiresponse", "your-signature");
//            body = String.format("{\"epiresponse\": \"%s\", \"signature\": \"%s\"}", "oaPAfHEJl6+gF5j6uuYVtQ==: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");

            BoundRequestBuilder request = client.preparePost(externalAPIUrl)
                    .setHeader("Content-Type", "application/json")
                    .setBody(body);

            CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                try {
                    request.execute().toCompletableFuture().thenAccept(response -> {
                        System.out.println("External Service Response: " + response.getResponseBody());
                        JSONObject resBody = new JSONObject(response.getResponseBody());
                        String resMsg = resBody.get("responseMessage").toString();
                        String resCode = resBody.get("responseCode").toString();
                        if (resMsg.equalsIgnoreCase("Success")){
                            cache.remove(reqRefNum);
                        }
                    }).exceptionally(ex -> {
                        System.out.println("triggerExternalCallback : Error calling external service: " + ex);
                        return null;
                    });
                } catch (Exception e) {
                    System.out.println("triggerExternalCallback : Error executing request: " + e);
                }
            }, executorService);
            System.out.println("triggerExternalCallback : Main thread can continue without waiting for response.");
            future.whenComplete((result, ex) -> {
                // Shut down executor service and close client once all tasks are completed
                executorService.shutdown(); // Properly shut down the executor service

                if (!executorService.isTerminated()) {
                    try {
                        if (!executorService.awaitTermination(60, TimeUnit.SECONDS)) {
                            executorService.shutdownNow(); // Force shutdown if tasks take too long
                        }
                    } catch (InterruptedException e) {
                        executorService.shutdownNow(); // Force shutdown if interrupted
                    }
                }
                try {
                    client.close();
                } catch (IOException e) {
                    System.out.println("Error  AsyncHttpClient: " + e);
                }
            });
        } catch (Exception e) {
            System.out.println("Error initializing AsyncHttpClient: " + e);
        }
    }

    public static void main(String[] args) throws IOException {
//        triggerExternalCallback2();
        String json ="{\n" +
                "    \"client_dtls\": [\n" +
                "        {\n" +
                "            \"src_dp_id\": \"IN302871\",\n" +
                "            \"exctn_date\": \"2024-11-05\",\n" +
                "            \"src_clnt_id\": \"55692556\",\n" +
                "            \"market_typ\": \"96\",\n" +
                "            \"setlmnt_num\": \"GEOJ123\",\n" +
                "            \"poa_ddpi_id\": \"\",\n" +
                "            \"edis_ddpi_flag\": \"E\",\n" +
                "            \"edis_ref_num\": \"9828967207192106\",\n" +
                "            \"blck_indctor\": \"1\",\n" +
                "            \"ddt_erly_payin_flag\": \"\",\n" +
                "            \"clnt_ucc\": \"UGM021\",\n" +
                "            \"trdng_mem_id\": \"13372\",\n" +
                "            \"exchng_id\": \"01\",\n" +
                "            \"seg_id\": \"01\",\n" +
                "            \"isin_dtls\": [\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"quantity\": \"000000001000000\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\"\n" +
                "                },\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"quantity\": \"000000001000000\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\"\n" +
                "                }\n" +
                "            ]\n" +
                "        }\n" +
                "    ]\n" +
                "}";

        String json2= "{\n" +
                "    \"req_ref_num\": \"123456\",\n" +
                "    \"resp_time\": \"12-12-2024 14:31:14\",\n" +
                "    \"speede_tr_num\": \"9993980\",\n" +
                "    \"status\": [\n" +
                "        {\n" +
                "            \"status_code\": \"0\",\n" +
                "            \"status_desc\": \"Accepted at Speede\"\n" +
                "        }\n" +
                "    ],\n" +
                "    \"client_dtls\": [\n" +
                "        {\n" +
                "            \"src_dp_id\": \"IN302871\",\n" +
                "            \"src_clnt_id\": \"55692556\",\n" +
                "            \"isin_dtls\": [\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"178516562368889\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"73\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                }\n" +
                "            ]\n" +
                "        },\n" +
                "        {\n" +
                "            \"src_dp_id\": \"IN302871\",\n" +
                "            \"src_clnt_id\": \"55692556\",\n" +
                "            \"isin_dtls\": [\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"178516562368889\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"73\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                },\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"191407077139051\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"84\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                }\n" +
                "            ]\n" +
                "        },\n" +
                "        {\n" +
                "            \"src_dp_id\": \"IN302871\",\n" +
                "            \"src_clnt_id\": \"55692556\",\n" +
                "            \"isin_dtls\": [\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"178516562368889\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"73\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                },\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"191407077139051\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"84\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                },\n" +
                "                {\n" +
                "                    \"isin\": \"INE211B01039\",\n" +
                "                    \"intrnl_ref_num\": \"3203785\",\n" +
                "                    \"speede_instr_num\": \"191407077139051\",\n" +
                "                    \"crnt_ordr_stts_instr\": \"84\",\n" +
                "                    \"accptd_qty\": \"000000001000000\",\n" +
                "                    \"rejctd_qty\": \"0\",\n" +
                "                    \"error\": []\n" +
                "                }\n" +
                "            ]\n" +
                "        }\n" +
                "    ]\n" +
                "}";
//        createCallbackResponse2(json2, "123456");
//        triggerExternalCallback("","12312312");
        System.out.println("End: " );
    }

}

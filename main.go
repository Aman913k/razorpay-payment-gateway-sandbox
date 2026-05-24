package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"
	"github.com/razorpay/razorpay-go"
	"github.com/razorpay/razorpay-go/utils"
)

type OrderRequest struct {
	Amount   int    `json:"amount"`
	Currency string `json:"currency"`
}

type VerificationRequest struct {
	OrderID   string `json:"razorpay_order_id"`
	PaymentID string `json:"razorpay_payment_id"`
	Signature string `json:"razorpay_signature"`
}

type WebhookEvent struct {
	ID        string                 `json:"id"`
	Event     string                 `json:"event"`
	CreatedAt int64                  `json:"created_at"`
	Payload   map[string]interface{} `json:"payload"`
}

var (
	client *razorpay.Client
	orders = make(map[string]string)
	db     []WebhookEvent
)

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Println("[INFO] .env not found. Using system env variables")
	}

	keyID := os.Getenv("RAZORPAY_KEY_ID")
	keySecret := os.Getenv("RAZORPAY_KEY_SECRET")

	if keyID == "" || keySecret == "" {
		log.Fatal("[FATAL] Missing Razorpay credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET)")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	client = razorpay.NewClient(keyID, keySecret)

	http.HandleFunc("/config", configHandler)
	http.HandleFunc("/create-order", createOrderHandler)
	http.HandleFunc("/verify-payment", verifyPaymentHandler)
	http.HandleFunc("/create-webhook", createWebhookHandler)
	http.HandleFunc("/webhook", webhookHandler)
	http.HandleFunc("/events", listEventsHandler)

	http.Handle("/", http.FileServer(http.Dir("./public")))

	log.Printf("[START] Server running on http://localhost:%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func configHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"razorpay_key_id": os.Getenv("RAZORPAY_KEY_ID"),
	})
}

func createOrderHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req OrderRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		log.Printf("[ERROR] Failed to parse order request body: %v", err)
		http.Error(w, "Invalid body", http.StatusBadRequest)
		return
	}

	data := map[string]interface{}{
		"amount":   req.Amount,
		"currency": req.Currency,
		"receipt":  fmt.Sprintf("receipt_%d", time.Now().Unix()),
	}

	order, err := client.Order.Create(data, nil)
	if err != nil {
		log.Printf("[ERROR] Razorpay order creation failed: %v", err)
		http.Error(w, "Order creation failed", http.StatusInternalServerError)
		return
	}

	orderID, ok := order["id"].(string)
	if !ok {
		log.Println("[ERROR] Created order payload missing string ID asset")
		http.Error(w, "Internal payload error", http.StatusInternalServerError)
		return
	}

	orders[orderID] = "created"
	log.Printf("[SUCCESS] Order Created: %s", orderID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(order)
}

func verifyPaymentHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req VerificationRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		log.Printf("[ERROR] Failed to parse verification request body: %v", err)
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	params := map[string]interface{}{
		"razorpay_order_id":   req.OrderID,
		"razorpay_payment_id": req.PaymentID,
	}

	ok := utils.VerifyPaymentSignature(
		params,
		req.Signature,
		os.Getenv("RAZORPAY_KEY_SECRET"),
	)

	if !ok {
		log.Printf("[WARN] Payment verification failed for OrderID: %s", req.OrderID)
		http.Error(w, "Payment verification failed", http.StatusBadRequest)
		return
	}

	orders[req.OrderID] = "paid"
	log.Println("[SUCCESS] Payment verified manually:", req.OrderID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status": "success",
	})
}

func createWebhookHandler(w http.ResponseWriter, r *http.Request) {
	accountID := os.Getenv("RAZORPAY_ACCOUNT_ID")
	webhookURL := os.Getenv("WEBHOOK_URL")
	secret := os.Getenv("WEBHOOK_SECRET")

	if accountID == "" || webhookURL == "" || secret == "" {
		log.Println("[ERROR] Cannot configure webhook, missing environmental variables.")
		http.Error(w, "Missing env values", http.StatusBadRequest)
		return
	}

	data := map[string]interface{}{
		"url":         webhookURL,
		"alert_email": "test@gmail.com",
		"secret":      secret,
		"events": []string{
			"payment.authorized",
			"payment.failed",
			"payment.captured",
			"payment.dispute.created",
			"refund.created",
			"refund.failed",
		},
	}

	resp, err := client.Webhook.Create(accountID, data, nil)
	if err != nil {
		log.Printf("[ERROR] Direct webhook registration failed: %v", err)
		http.Error(w, "Webhook creation failed", http.StatusInternalServerError)
		return
	}

	log.Println("[SUCCESS] Webhook endpoint auto-registered with Razorpay platform")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	log.Println("\n=================== WEBHOOK EVENT INCOMING ===================")

	// 1. Read request safely
	body, err := io.ReadAll(r.Body) // need .....
	if err != nil {
		log.Printf("[ERROR] Webhook body unreadable: %v", err)
		http.Error(w, "Can't read body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	log.Printf("[DEBUG] Bytes Received: %d", len(body))
	log.Printf("[DEBUG] Raw Body String:\n%s", string(body))

	// 2. Fetch headers & secrets for validation
	signature := r.Header.Get("X-Razorpay-Signature")
	secret := os.Getenv("WEBHOOK_SECRET")

	log.Printf("[DEBUG] X-Razorpay-Signature Header: %s", signature)
	log.Printf("[DEBUG] WEBHOOK_SECRET Used for matching: %s", secret)

	if signature == "" {
		log.Println("[WARN] Rejecting request: Missing 'X-Razorpay-Signature' header component")
		http.Error(w, "Missing signature header", http.StatusBadRequest)
		return
	}

	// 3. Perform cryptographic verification BEFORE writing any status response

	valid := utils.VerifyWebhookSignature(string(body), signature, secret)
	if !valid {
		log.Println("[CRITICAL] Verification Failed: Checksum signature did not match payload hash body!")
		http.Error(w, "Webhook signature invalid", http.StatusUnauthorized)
		return
	}
	log.Println("[INFO] Cryptographic validation passed.")

	// 4. Decode payload map
	var payload map[string]interface{}
	err = json.Unmarshal(body, &payload)
	if err != nil {
		log.Printf("[ERROR] Webhook received valid signature layout but broken JSON: %v", err)
		http.Error(w, "Invalid JSON structure data", http.StatusBadRequest)
		return
	}

	// 5. Safely isolate event metadata directly from dynamic structure
	eventType, _ := payload["event"].(string)
	eventID, ok := payload["id"].(string)
	if !ok || eventID == "" {
		eventID = fmt.Sprintf("evt_generated_%d", time.Now().Unix())
		log.Printf("[WARN] Field payload['id'] was empty. Generated alternative timestamp ID: %s", eventID)
	}

	log.Printf("[INFO] Extracted properties -> Event Type: %s | Event ID: %s", eventType, eventID)

	// 6. Record instance inside volatile structure array
	event := WebhookEvent{
		ID:        eventID,
		Event:     eventType,
		CreatedAt: time.Now().Unix(),
		Payload:   payload,
	}

	db = append(db, event)

	log.Printf("[SUCCESS] Event commit saved. System runtime database total count: %d", len(db))
	log.Println("==============================================================")

	// 7. Write single explicit outbound response payload code closure
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Webhook received and logged",
		"status":  "processed",
	})
}

func listEventsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if db == nil {
		db = []WebhookEvent{}
	}
	log.Printf("[INFO] Client reading current local event logs. Total collection size: %d", len(db))
	json.NewEncoder(w).Encode(db)
}

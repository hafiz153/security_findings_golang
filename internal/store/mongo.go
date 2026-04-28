package store

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoStore implements the Store interface using MongoDB
type MongoStore struct {
	client     *mongo.Client
	database   *mongo.Database
	scans      *mongo.Collection
	findings   *mongo.Collection
	rules      *mongo.Collection
}

// NewMongoStore creates a new MongoStore
func NewMongoStore(uri, dbName string) (*MongoStore, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, err
	}

	// Ping to verify connection
	err = client.Ping(ctx, nil)
	if err != nil {
		return nil, err
	}

	db := client.Database(dbName)

	return &MongoStore{
		client:   client,
		database:  db,
		scans:    db.Collection("scans"),
		findings:  db.Collection("findings"),
		rules:     db.Collection("rules"),
	}, nil
}

// Connect establishes connection to MongoDB
func (s *MongoStore) Connect(ctx context.Context) error {
	return s.client.Ping(ctx, nil)
}

// Ping verifies MongoDB connection
func (s *MongoStore) Ping(ctx context.Context) error {
	return s.client.Ping(ctx, nil)
}

// Close closes the MongoDB connection
func (s *MongoStore) Close(ctx context.Context) error {
	return s.client.Disconnect(ctx)
}

// getFindingFilter converts FindingFilter to bson.M
func getFindingFilter(filter models.FindingFilter) bson.M {
	bsonFilter := bson.M{}

	if filter.ScanID != "" {
		bsonFilter["scan_id"] = filter.ScanID
	}
	if filter.Severity != "" {
		bsonFilter["severity"] = filter.Severity
	}
	if filter.Scanner != "" {
		bsonFilter["scanner"] = filter.Scanner
	}
	if filter.Status != "" {
		bsonFilter["metadata.status"] = filter.Status
	}
	if filter.RuleID != "" {
		bsonFilter["rule_id"] = filter.RuleID
	}

	return bsonFilter
}

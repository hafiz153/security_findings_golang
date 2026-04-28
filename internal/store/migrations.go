package store

import (
	"context"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// CreateIndexes creates all required indexes for the collections
func (s *MongoStore) CreateIndexes(ctx context.Context) error {
	// Create indexes for scans collection
	scansIndexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "scan_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "started_at", Value: -1}},
		},
		{
			Keys: bson.D{{Key: "status", Value: 1}},
		},
	}
	_, err := s.scans.Indexes().CreateMany(ctx, scansIndexes)
	if err != nil {
		return err
	}

	// Create indexes for findings collection
	findingsIndexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "finding_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "scan_id", Value: 1}},
		},
		{
			Keys: bson.D{{Key: "severity", Value: 1}, {Key: "scanner", Value: 1}},
		},
		{
			Keys: bson.D{{Key: "fingerprint", Value: 1}},
		},
		{
			Keys: bson.D{{Key: "rule_id", Value: 1}},
		},
		{
			Keys: bson.D{{Key: "metadata.status", Value: 1}},
		},
	}
	_, err = s.findings.Indexes().CreateMany(ctx, findingsIndexes)
	if err != nil {
		return err
	}

	// Create indexes for rules collection
	rulesIndexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "rule_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "scanner", Value: 1}, {Key: "enabled", Value: 1}},
		},
	}
	_, err = s.rules.Indexes().CreateMany(ctx, rulesIndexes)
	if err != nil {
		return err
	}

	return nil
}
